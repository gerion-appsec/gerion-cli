"""What a repository hides is reported and marked, never left out: the platform would take it as fixed."""
import shutil
import subprocess

import pytest

from gerion_cli.commands.base import count_findings_at_or_above, report_ignored
from gerion_cli.core import FailOn
from gerion_cli.output.formats import generate_markdown_content, generate_sarif_content
from gerion_cli.tools import (
    parse_iac_tool_output,
    parse_sast_tool_output,
    parse_sca_tool_output,
    parse_secrets_tool_output,
    run_iac_tool,
    run_sast_tool,
    run_sca_tool,
    run_secrets_tool,
)
from gerion_cli.tools._runner import ToolError
from gerion_cli.tools.secrets import is_example
from gerion_cli.tools.suppressions import add_suppressed, has_file

# In two pieces, or the scanners of the repositories would take it for a real token
TOKEN = "ghp_" + "k7Qz9LxB2mVt4RwYp8Nc3HsJd6Gf1Ae5Tb0u"
needs = {tool: pytest.mark.skipif(not shutil.which(tool), reason=f"{tool} is not installed")
         for tool in ("gitleaks", "opengrep", "kics")}


def _opengrep_help() -> str:
    if not shutil.which("opengrep"):
        return ""
    return subprocess.run(["opengrep", "scan", "--help=plain"], capture_output=True, text=True).stdout


def _marks(findings) -> dict[str, str | None]:
    return {f"{f['file_path']}:{f['line_number']}": f["ignored"] for f in findings}


def _secrets(path, metadata, scanned=None):
    return _marks(parse_secrets_tool_output(run_secrets_tool(str(scanned or path)), metadata, str(path)))


@needs["gitleaks"]
@pytest.mark.parametrize("hide", ["comment", "config", "ignore file", "ignore file, relative"])
def test_a_hidden_secret(tmp_path, mock_metadata, monkeypatch, hide):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_text(f'token = "{TOKEN}"' + ("  # gitleaks:allow" if hide == "comment" else "") + "\n")
    if hide == "config":
        (tmp_path / ".gitleaks.toml").write_text('[extend]\nuseDefault = true\n[[allowlists]]\npaths = ["a.py"]\n')
    elif hide.startswith("ignore"):
        (tmp_path / ".gitleaksignore").write_text(f"a.py:github-pat:1\n{tmp_path}/a.py:github-pat:1\n")
    # Gitleaks does not read the configuration when it is given a file
    for scanned in (".", str(tmp_path), *(["a.py"] if hide != "config" else [])):
        assert _secrets(tmp_path, mock_metadata, scanned) == {"a.py:1": "suppressed"}, scanned
    assert not list(tmp_path.glob("gerion-*"))


@needs["gitleaks"]
def test_the_rules_of_the_repository_still_apply(tmp_path, mock_metadata):
    (tmp_path / ".gitleaks.toml").write_text(
        "[extend]\nuseDefault = true\n[[rules]]\nid = 'own'\nregex = '''OWN-[0-9]{6}'''\n")
    (tmp_path / "a.txt").write_text("OWN-123456\n")
    (tmp_path / "b.py").write_text(f'token = "{TOKEN}"\n')
    assert _secrets(tmp_path, mock_metadata) == {"a.txt:1": None, "b.py:1": None}


BODY = "Ab1/" * 16


@pytest.mark.parametrize("rule, match, expected", [
    ("private-key", "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----", True),
    ("private-key", "-----BEGIN PRIVATE KEY-----\nYOUR_KEY_HERE\n-----END PRIVATE KEY-----", True),
    ("private-key", '"-----BEGIN PRIVATE KEY-----\\nBASE64 ENCODED KEY WITH \\n FOR THE LINES\\n-----END PRIVATE KEY-----"', True),
    ("private-key", 'key.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----', True),
    ("private-key", "-----BEGIN RSA PRIVATE KEY-----\\n{$key}\\n-----END RSA PRIVATE KEY-----", True),
    ("private-key", f"-----BEGIN PRIVATE KEY-----\n{BODY}\n...\n-----END PRIVATE KEY-----", False),
    ("private-key", f"-----BEGIN PRIVATE KEY-----\\n{BODY}\\n-----END PRIVATE KEY-----", False),
    # Short lines, each one in its own string
    ("private-key", '-----BEGIN PRIVATE KEY-----\\n" +\n  "Ab1/Ab1/Ab1/Ab1/Ab1/Ab1/\\n" +\n  "Ab1/Ab1/Ab1/Ab1/Ab1/Ab1/\\n-----END', False),
    ("private-key", f"-----BEGIN PRIVATE KEY-----\n...\n-----BEGIN RSA PRIVATE KEY-----\n{BODY}\n-----END", False),
    ("private-key", f"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n{BODY}\n-----END", False),
    ("aws-access-token", "AKIA...", False),
])
def test_only_what_cannot_be_a_secret_is_an_example(rule, match, expected):
    assert is_example({"RuleID": rule, "Match": match}) is expected


def test_the_retired_rules_are_left_out(monkeypatch):
    def leak(rule, secret):
        return {"File": "a.py", "RuleID": rule, "StartLine": 1, "Match": secret, "Secret": secret}
    commit = "1f0c5b9a7d3e2f4a6b8c0d1e2f3a4b5c6d7e8f90"
    kept = [leak("sourcegraph-access-token", f"sgp_{commit}"), leak("github-pat", TOKEN)]
    retired = [leak("generic-api-key", commit), leak("sourcegraph-access-token", commit)]
    monkeypatch.setattr("gerion_cli.tools.secrets.add_suppressed", lambda *args, **kwargs: retired + kept)
    monkeypatch.setattr("gerion_cli.tools.secrets._run_gitleaks", lambda *args: [])
    assert run_secrets_tool(".") == kept


@pytest.fixture
def md5_rule(tmp_path_factory):
    rules = tmp_path_factory.mktemp("rules") / "r.yml"
    rules.write_text("rules:\n- {id: md5, pattern: hashlib.md5(...), message: m, languages: [python], severity: ERROR}\n")
    return str(rules)


@needs["opengrep"]
@pytest.mark.skipif("--semgrepignore-filename" not in _opengrep_help(), reason="needs Opengrep 2")
def test_hidden_code_findings_do_not_change_the_ids_of_the_others(tmp_path, mock_metadata, md5_rule):
    code = tmp_path / "a.py"

    def scan():
        findings = parse_sast_tool_output(run_sast_tool(str(tmp_path), rules=md5_rule), mock_metadata, str(tmp_path))
        return {f["finding_id"]: (f["line_number"], f["ignored"]) for f in findings}

    code.write_text("import hashlib\nhashlib.md5(b'x')\nhashlib.md5(b'x')\n")
    before = scan()
    code.write_text("import hashlib\nhashlib.md5(b'x')  # noopengrep\nhashlib.md5(b'x')\n")
    assert scan().keys() == before.keys() and sorted(scan().values()) == [(2, "suppressed"), (3, None)]
    (tmp_path / "b.py").write_text("import hashlib\nhashlib.md5(b'y')\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "c.py").write_text("import hashlib\nhashlib.md5(b'z')\n")
    with_b = scan()
    (tmp_path / ".semgrepignore").write_text("b.py\nnode_modules/\n")
    assert scan().keys() == with_b.keys() and sorted(scan().values()) == [(2, "suppressed"), (2, "suppressed"), (3, None)]


@needs["kics"]
@pytest.mark.parametrize("hide", ["file", "line", "config"])
def test_hidden_infrastructure_findings(tmp_path, mock_metadata, hide):
    dockerfile = tmp_path / "sub" / "Dockerfile"
    dockerfile.parent.mkdir()

    def scan(path=tmp_path):
        findings = parse_iac_tool_output(run_iac_tool(str(path)), mock_metadata, str(tmp_path))
        return {(f["finding_id"], f["file_path"], f["title"]): f["ignored"] for f in findings}

    comment = {"file": "# kics-scan ignore", "line": "# kics-scan ignore-line"}.get(hide, "# nothing")
    dockerfile.write_text("# nothing\nFROM ubuntu:latest\nRUN sudo ls\n")
    before = scan()
    dockerfile.write_text(f"{comment}\nFROM ubuntu:latest\nRUN sudo ls\n")
    if hide == "config":
        (tmp_path / "kics.config").write_text("exclude-severities:\n  - high\n  - medium\n  - low\n  - info\n")
    after = scan()
    assert set(before.values()) == {None} and after.keys() == before.keys()
    assert {file for _, file, _ in after} == {"sub/Dockerfile"} and "suppressed" in after.values()
    if hide != "config":
        assert scan(dockerfile) == after


def test_a_failure_looking_for_what_is_hidden_does_not_lose_the_scan(capsys):
    def fail():
        raise ToolError("timed out")
    assert add_suppressed("Tool", [{"id": 1}], fail, key=lambda item: item["id"]) == [{"id": 1}]
    assert "timed out" in " ".join(capsys.readouterr().err.split())


def test_an_ignore_file_above_the_scanned_directory_is_seen(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path / "repo")], check=True)
    inside = tmp_path / "repo" / "a" / "b"
    inside.mkdir(parents=True)
    (tmp_path / ".semgrepignore").touch()  # outside the repository
    assert not has_file(str(inside), ".semgrepignore")
    (tmp_path / "repo" / ".semgrepignore").touch()
    assert has_file(str(inside), ".semgrepignore")


def test_marked_findings_do_not_fail_the_build_nor_appear_in_reports(capsys):
    findings = [
        {"finding_id": f"F{n}", "title": f"T{n}", "severity": "HIGH", "scan_type": "SAST", "file_path": "a.py", "ignored": mark}
        for n, mark in enumerate([None, "suppressed", "example"])
    ]
    assert count_findings_at_or_above(findings, FailOn.HIGH) == 1 and report_ignored(findings) == 1
    printed = " ".join(capsys.readouterr().err.split())
    assert "hides 1 finding(s)" in printed and "a.py (1)" in printed
    results = {"metadata": {}, "findings": findings}
    assert "T1" not in generate_markdown_content(results) and "**Total Findings**: 1" in generate_markdown_content(results)
    assert len(generate_sarif_content(results)["runs"][0]["results"]) == 1


def test_a_hidden_package_is_marked(tmp_path, mock_metadata, monkeypatch):
    def package(name):
        return {"package": {"name": name, "version": "1.0", "ecosystem": "npm"}, "vulnerabilities": [{"id": f"GHSA-{name}"}]}

    source = {"path": str(tmp_path / "package-lock.json"), "type": "lockfile"}
    runs = []

    def fake_scanner(code_path, timeout, *options):
        runs.append(options)
        return [{"source": source, "packages": [package("a"), package("b")] if options else [package("a")]}]

    monkeypatch.setattr("gerion_cli.tools.sca._run_osv_scanner", fake_scanner)
    assert len(run_sca_tool(str(tmp_path))) == 1 and runs == [()]
    (tmp_path / "osv-scanner.toml").touch()
    findings = parse_sca_tool_output(run_sca_tool(str(tmp_path)), mock_metadata, str(tmp_path))
    assert {f["component_name"]: f["ignored"] for f in findings} == {"a": None, "b": "suppressed"}
