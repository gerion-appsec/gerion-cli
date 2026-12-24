"""The id of a finding survives moving code and scanning from another directory, and names the id of 1.2."""
import hashlib
import subprocess

import pytest

from gerion_cli.core import get_scan_root
from gerion_cli.tools.parser import (
    parse_iac_tool_output,
    parse_sast_tool_output,
    parse_sca_tool_output,
    parse_secrets_tool_output,
)


def _id_of_1_2(*strings):
    return hashlib.sha256("".join(strings).encode()).hexdigest()[:12]


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "src").mkdir()
    return tmp_path


def _match(path, line, code="eval(x)", rule="no-eval", **extra):
    return {"check_id": rule, "path": str(path), "start": {"line": line},
            "extra": {"severity": "ERROR", "message": "m", "lines": code}, **extra}


def _sast_ids(metadata, root, *matches):
    return [f["finding_id"] for f in parse_sast_tool_output(list(matches), metadata, root)]


def test_moving_or_reformatting_code_keeps_the_sast_id(mock_metadata, repo):
    root, path = get_scan_root(repo), repo / "src" / "a.py"
    before = _sast_ids(mock_metadata, root, _match(path, 1))
    assert _sast_ids(mock_metadata, root, _match(path, 90, "    eval( x )  # nosemgrep: no-eval")) == before
    assert _sast_ids(mock_metadata, root, _match(path, 1, "eval(y)")) != before
    assert _sast_ids(mock_metadata, root, _match(repo / "src" / "b.py", 1)) != before
    assert _sast_ids(mock_metadata, root, _match(path, 1, rule="other")) != before


def test_repeated_code_gets_different_ids_whatever_the_order_of_the_report(mock_metadata, repo):
    root, path = get_scan_root(repo), repo / "a.py"
    ids = _sast_ids(mock_metadata, root, _match(path, 1), _match(path, 5))
    assert len(set(ids)) == 2
    assert _sast_ids(mock_metadata, root, _match(path, 9), _match(path, 3)) == ids


def test_one_sast_finding_per_rule_and_line(mock_metadata, repo):
    path = repo / "a.py"
    matches = [_match(path, 1), _match(path, 1), _match(path, 2)]
    assert len(_sast_ids(mock_metadata, get_scan_root(repo), *matches)) == 2


def test_paths_and_ids_do_not_depend_on_the_working_directory(mock_metadata, repo, monkeypatch):
    seen = set()
    for cwd, path in ((repo, "src/a.py"), (repo / "src", "a.py"), (repo, str(repo / "src" / "a.py"))):
        monkeypatch.chdir(cwd)
        for code_path in (".", str(cwd), str(repo / "src")):
            [finding] = parse_sast_tool_output([_match(path, 1)], mock_metadata, get_scan_root(code_path))
            seen.add((finding["file_path"], finding["finding_id"]))
    assert len(seen) == 1
    assert seen.pop()[0] == "src/a.py"


def test_the_sast_finding_names_its_id_in_1_2(mock_metadata, repo):
    match = _match(repo / "a.py", 7, previous_check_id="opt.rules.no-eval", previous_path="proj/a.py")
    [finding] = parse_sast_tool_output([match], mock_metadata, get_scan_root(repo))
    assert finding["previous_finding_id"] == _id_of_1_2("proj/a.py", "7", "opt.rules.no-eval")
    assert finding["title"] == "no-eval"


def _query(path, line, **file):
    return {"query_name": "q", "query_id": "Q1", "severity": "HIGH",
            "files": [{"file_name": path, "line": line, "search_key": "FROM={{alpine}}", **file}]}


def test_iac_ids_use_the_place_in_the_document(mock_metadata, repo):
    root, path = get_scan_root(repo), str(repo / "Dockerfile")

    def parse(*queries):
        return parse_iac_tool_output(list(queries), mock_metadata, root)

    [before], [moved] = parse(_query(path, 1)), parse(_query(path, 8))
    [other] = parse(_query(path, 1, search_key="FROM={{debian}}"))
    assert before["finding_id"] == moved["finding_id"] != other["finding_id"]
    assert before["previous_finding_id"] == _id_of_1_2(path, "Q1", "1")
    assert before["file_path"] == "Dockerfile"
    repeated = parse({**_query(path, 1), "files": _query(path, 1)["files"] + _query(path, 2)["files"]})
    assert len({f["finding_id"] for f in repeated}) == 2


def test_several_results_on_one_line_give_the_same_id_in_any_order(mock_metadata, repo):
    root = get_scan_root(repo)
    files = [_query(str(repo / "api.yml"), 1, search_key=key)["files"][0] for key in ("security", "servers")]
    iac = [parse_iac_tool_output([{**_query("", 1), "files": order}], mock_metadata, root)
           for order in (files, files[::-1])]
    matches = [_match(repo / "a.py", 1, code) for code in ("eval(x)", "eval(x,\n y)")]
    sast = [parse_sast_tool_output(order, mock_metadata, root) for order in (matches, matches[::-1])]
    for one, other in (iac, sast):
        assert len(one) == len(other) == 1
        assert one[0]["finding_id"] == other[0]["finding_id"]


def test_secret_ids_change_only_with_the_path_or_the_secret(mock_metadata, repo, monkeypatch):
    monkeypatch.chdir(repo)
    leak = {"File": "src/a.py", "Match": "key = 'abc'", "RuleID": "r", "Secret": "abc", "StartLine": 3}
    [same] = parse_secrets_tool_output([leak], mock_metadata, get_scan_root("."))
    assert (same["finding_id"], same["previous_finding_id"]) == (_id_of_1_2("src/a.py", "key = 'abc'", "r"), None)

    absolute = {**leak, "File": str(repo / "src" / "a.py")}
    [renamed] = parse_secrets_tool_output([absolute], mock_metadata, get_scan_root("."))
    assert renamed["finding_id"] == same["finding_id"]
    assert renamed["previous_finding_id"] == _id_of_1_2(absolute["File"], "key = 'abc'", "r")

    # A dismissal of one secret must not hide the next one in the same place
    [another] = parse_secrets_tool_output([{**leak, "Match": "key = 'xyz'"}], mock_metadata, get_scan_root("."))
    assert another["finding_id"] != same["finding_id"]


def test_sca_ids_of_a_subdirectory_scan(mock_metadata, repo):
    output = [{"source": {"path": str(repo / "src" / "uv.lock")}, "packages": [
        {"package": {"name": "p", "version": "1"}, "vulnerabilities": [{"id": "V"}]}]}]
    whole, part = (
        parse_sca_tool_output(output, {**mock_metadata, "code_path": str(path)}, get_scan_root(path))[0]
        for path in (repo, repo / "src")
    )
    assert whole["file_path"] == part["file_path"] == "src/uv.lock"
    assert whole["finding_id"] == part["finding_id"] == _id_of_1_2("src/uv.lock", "p", "1")
    assert (whole["previous_finding_id"], part["previous_finding_id"]) == (None, _id_of_1_2("uv.lock", "p", "1"))


def test_scan_root_outside_a_repository_and_in_a_home_repository(tmp_path, monkeypatch):
    project = tmp_path / "work" / "project"
    project.mkdir(parents=True)
    (project / "a.py").touch()
    assert get_scan_root(project) == get_scan_root(project / "a.py") == str(project)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    assert get_scan_root(project) == str(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert get_scan_root(project) == str(project)


@pytest.mark.parametrize(("secret", "kind"), [
    ("1f0c5b9a7d3e2f4a6b8c0d1e2f3a4b5c6d7e8f90", "generic-api-key"),
    ("sgp_not-a-real-token", "sourcegraph-access-token"),
    ("sgp_local_not-a-real-token", "sourcegraph-access-token"),
])
def test_a_commit_is_not_the_key_of_a_provider(mock_metadata, secret, kind):
    leak = {"File": "a_test.go", "RuleID": "sourcegraph-access-token", "Match": secret, "Secret": secret, "StartLine": 1}
    [finding] = parse_secrets_tool_output([leak], mock_metadata)
    [other] = parse_secrets_tool_output([{**leak, "RuleID": "generic-api-key"}], mock_metadata)
    assert finding["title"] == f"Hard coded secret: {kind}"
    assert finding["finding_id"] != other["finding_id"]  # still the id of the rule of Gitleaks
