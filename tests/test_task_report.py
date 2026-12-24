"""The report by tasks: what to do, why, how and where, as the platform gives it."""
import importlib
import json

import httpx
import pytest
import typer
from typer.testing import CliRunner

from gerion_cli.output.task_report import places, task_title, tasks_to_markdown

report_module = importlib.import_module("gerion_cli.commands.report")


def task(**changes):
    return {
        "name": "SQL query built with data", "scan_type": "SAST", "severity": "HIGH", "status": "Open", "findings": 2, "fixed": 1,
        "without_fix": 2, "version": None, "fix": None, "reachability": None, "hidden_severity": None, "rule_id": "sql.rule",
        "cwe": ["CWE-89", "CWE-89: SQL Injection"], "files": 2, "file_path": None, "first_found": "2026-12-01T10:00:00Z", "description": "A value is part\n# of the query",
        "mitigation": "Use parameters", "vulnerabilities": [], "cost": 600.0,
        "locations": [{"file_path": "a.py", "line_number": 3, "status": "Open"}, {"file_path": "b.py", "status": "Mitigated"}],
    } | changes


def report(*tasks, **changes):
    severities = dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), 0) | {"HIGH": len(tasks)}
    return {
        "tasks": len(tasks), "findings": 2 * len(tasks), "severities": severities, "cost": 600.0, "not_counted": {"test": 4},
        "branches": [{"repository_name": "shop", "branch_name": "main", "score": 81, "grade": "B",
                      "scans": [{"scan_type": "SAST", "created_at": "2026-12-24T09:00:00Z", "commit_hash": "abcdef1234567"}]}],
        "total": len(tasks), "described": list(tasks),
    } | changes


@pytest.fixture
def platform(monkeypatch):
    """What the platform answers, by the last part of the path, and what it was asked."""
    class Platform:
        answers = {"tasks": lambda params: report(task())}
        asked = []

        def __call__(self, request):
            path = request.url.path.rsplit("/", 1)[-1]
            params = dict(request.url.params)
            self.asked.append((path, params))
            answer = self.answers.get(path)
            return httpx.Response(200, json=answer(params)) if answer else httpx.Response(404)

    fake = Platform()
    fake.asked = []
    client = httpx.Client
    monkeypatch.setattr("httpx.Client", lambda **kwargs: client(
        base_url=kwargs["base_url"], headers=kwargs["headers"], transport=httpx.MockTransport(fake)))
    monkeypatch.setattr("gerion_cli.api.auth.authenticate_with_api", lambda *a: "jwt")
    return fake


@pytest.fixture
def run(tmp_path):
    app = typer.Typer()
    app.command()(report_module.report)

    def run(*args):
        return CliRunner().invoke(app, [
            str(tmp_path), "--repo", "shop", "--branch", "main", "--api-url", "https://api.test", "--api-key", "k", *args])
    return run


def test_the_terminal_shows_what_to_do(platform, run):
    output = run().output
    for text in ("SQL query built with data", "Fix: Use parameters", "a.py:3", "b.py — mitigated", "1 already fixed",
                 "81 / 100, grade B", "4 in tests", "SAST 2026-12-24 (abcdef12)", "CWE-89"):
        assert text in output
    assert "SQL Injection" not in output
    assert platform.asked == [("tasks", {"repository_name": "shop", "branch_name": "main", "open_only": "true", "limit": "200"})]


def test_every_page_is_in_the_report(platform, run, tmp_path):
    names = [f"task {n}" for n in range(5)]
    platform.answers["tasks"] = lambda params: report(
        *(task(name=name) for name in names[int(params.get("offset", 0)):][:2]), total=5, tasks=5)
    run("--view", "tasks", "--format", "json", "-o", str(tmp_path / "r.json"))
    assert [t["name"] for t in json.loads((tmp_path / "r.json").read_text())["described"]] == names


def test_json_is_still_the_list_of_findings(platform, run, tmp_path):
    platform.answers["findings"] = lambda params: [{"finding_id": "1"}]
    run("--format", "json", "-o", str(tmp_path / "r.json"))
    assert json.loads((tmp_path / "r.json").read_text()) == [{"finding_id": "1"}]


def test_an_older_platform_gives_the_findings(platform, run):
    platform.answers = {"findings": lambda params: [{"finding_id": "1", "title": "Old finding", "severity": "HIGH"}]}
    result = run()
    assert result.exit_code == 0
    assert "Old finding" in result.output and "does not give tasks yet" in result.output + result.stderr


def test_an_unknown_branch_is_not_a_clean_one(platform, run):
    platform.answers["tasks"] = lambda params: report(branches=[], not_counted={})
    result = run()
    assert "has no scans of shop (main)" in result.output + result.stderr
    assert "Nothing to do" not in result.output


@pytest.mark.parametrize("format", ["markdown", "json", "pdf"])
def test_a_clean_branch_also_gets_its_file(platform, run, tmp_path, format):
    platform.answers["tasks"] = lambda params: report()
    output = tmp_path / "report"
    assert run("--view", "tasks", "--format", format, "-o", str(output)).exit_code == 0
    assert output.stat().st_size


def test_the_pdf_has_the_tasks(platform, run, tmp_path):
    many = [{"file_path": f"src/{n}.py", "line_number": n, "status": "Open"} for n in range(100)]
    platform.answers["tasks"] = lambda params: report(task(findings=300, locations=many), task(description=None, mitigation=None))
    output = tmp_path / "report.pdf"
    assert run("--format", "pdf", "-o", str(output)).exit_code == 0
    assert output.read_bytes().startswith(b"%PDF")


def test_a_task_in_markdown_cannot_be_broken_by_its_text():
    text = tasks_to_markdown(report(task(name="a | b\n# c")), "shop", "main", "today", True, True)
    assert "| 1 | HIGH | a \\| b # c | SAST | 2 files (2 findings) |" in text
    assert "CWE-89 · CWE-89" not in text
    assert "> A value is part\n> # of the query" in text
    assert "- [ ] a.py:3" in text
    assert [line for line in text.splitlines() if line.startswith("# ")] == ["# Gerion Security Report"]


def test_the_description_and_the_fix_can_be_left_out():
    text = tasks_to_markdown(report(task()), "shop", "main", "today", False, False)
    assert "Use parameters" not in text and "of the query" not in text


@pytest.mark.parametrize("changes, title", [
    ({"version": "1.0", "fix": "2.0", "without_fix": 0}, "Update lib 1.0 to 2.0"),
    ({"version": "1.0"}, "lib 1.0: no fixed version yet"),
    ({"without_fix": 1}, "Update lib"),
])
def test_the_title_of_a_dependency_says_what_to_do(changes, title):
    assert task_title(task(name="lib", scan_type="SCA", **changes)) == title


def test_the_places_that_are_not_shown_are_told():
    located = [{"file_path": f"{n}.py", "status": "Open", "mitigation": f"set {n}"} for n in range(3)]
    assert list(places(task(locations=located), True, limit=2)) == ["0.py — set 0", "1.py — set 1", "and 1 more places"]
    assert list(places(task(findings_left=3, locations=located), False))[-1] == "and 3 more findings"
    assert len(list(places(task(locations=located), False))) == 3


def test_the_table_tells_apart_the_secrets_of_each_file():
    secrets = [task(name="Hard coded secret: jwt", findings=1, files=1, file_path=path) for path in ("a.json", "b.json")]
    text = tasks_to_markdown(report(*secrets), "shop", "main", "today", True, True)
    assert "jwt | SAST | a.json |" in text and "jwt | SAST | b.json |" in text
