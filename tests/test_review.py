"""What is only a place to look at by hand is marked and does not count, but it is still reported."""
import json

import pytest

from gerion_cli.commands.base import count_findings_at_or_above, report_ignored
from gerion_cli.core import FailOn
from gerion_cli.tools import parse_iac_tool_output, parse_sast_tool_output
from gerion_cli.tools.generic_secrets import is_for_review
from gerion_cli.tools.iac import _mark_for_review
from gerion_cli.tools.sast import BUNDLED_RULES_FILE

PASSWORD = "Passwords And Secrets - Generic Password"
URL = "Passwords And Secrets - Password in URL"


@pytest.mark.parametrize("name, text, query, expected", [
    ("compose.yaml", "POSTGRES_PASSWORD: paperless", PASSWORD, False),
    ("Dockerfile", "ENV MYSQL_ROOT_PASSWORD=Password1!", PASSWORD, False),
    ("main.tf", 'administrator_login_password = "AdminPassword123!"', PASSWORD, False),
    ("compose.yaml", "PASSWORD: ${PASSWORD:-changeme}", PASSWORD, False),
    ("compose.yaml", "DATABASE_URL: postgres://app:secret@db/app", URL, False),
    ("k8s/secret.json", '{"apiVersion": "v1", "kind": "Secret", "data": {"password": "c2VjcmV0"}}', PASSWORD, False),
    ("stack.json", '{"Resources": {"Db": {"Password": "secret123"}}}', PASSWORD, False),
    ("broken.json", '{"password": "secret123"', PASSWORD, False),
    ("lang/it.json", '{"Remove the password": "Rimuovi la password"}', PASSWORD, True),
    ("list.json", '["password: secret123"]', PASSWORD, True),
    (".github/workflows/ci.yml", "POSTGRES_PASSWORD: postgres", PASSWORD, True),
    ("app/.gitlab-ci.yml", "DB_PASSWORD: postgres", PASSWORD, True),
    ("values.yaml", "#   password: firstpass", PASSWORD, True),
    ("compose.yaml", "PASSWORD: ${PASSWORD:?Variable not set}", PASSWORD, True),
    ("chart.yaml", 'password: "{{ .Values.password }}"', PASSWORD, True),
    ("main.tf", "password = var.password", PASSWORD, True),
    ("main.bicep", "var token = toLower(uniqueString(subscription().id))", "Passwords And Secrets - Generic Token", True),
    # The rest of KICS is not a guess
    (".github/workflows/ci.yml", "key: x", "Passwords And Secrets - Generic Private Key", False),
    (".github/workflows/ci.yml", "run: echo", "Run Block Injection", False),
])
def test_a_generic_password_counts_where_it_deploys_something(tmp_path, name, text, query, expected):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n")
    assert is_for_review(query, str(path), name, 1) is expected


def test_the_mark_reaches_the_finding_and_the_repository_goes_first(tmp_path, mock_metadata):
    (tmp_path / "a.yaml").write_text("password: firstpass\n# password: firstpass\n# password: firstpass\n")
    file = {"file_name": str(tmp_path / "a.yaml")}
    queries = [{"query_name": PASSWORD, "query_id": "1", "severity": "HIGH", "files": [
        {**file, "line": 1}, {**file, "line": 2}, {**file, "line": 3, "ignored": "suppressed"}]}]
    findings = parse_iac_tool_output(_mark_for_review(queries, str(tmp_path)), mock_metadata, str(tmp_path))
    assert {f["line_number"]: f["ignored"] for f in findings} == {1: None, 2: "review", 3: "suppressed"}


def test_an_audit_rule_is_reported_but_does_not_count(mock_metadata, capsys):
    def item(line, **more):
        return {"check_id": "r", "path": "a.c", "start": {"line": line}, "extra": {"lines": f"x{line}", "severity": "WARNING"}, **more}
    findings = parse_sast_tool_output([item(1), item(2, review=True), item(3, review=True, ignored="suppressed")], mock_metadata)
    assert {f["line_number"]: f["ignored"] for f in findings} == {1: None, 2: "review", 3: "suppressed"}
    assert report_ignored(findings) == count_findings_at_or_above(findings, FailOn.LOW) == 1
    assert "1 finding(s) are places to review by hand" in " ".join("".join(capsys.readouterr()).split())


def test_the_bundle_never_leaves_a_high_severity_for_review():
    rules = json.loads(BUNDLED_RULES_FILE.read_text())["rules"]
    review = [rule for rule in rules if rule["metadata"]["gerion"].get("review")]
    assert review and not {rule["severity"] for rule in review} & {"ERROR", "HIGH", "CRITICAL"}


def test_what_is_information_for_kics_keeps_its_severity_and_does_not_count(mock_metadata):
    def query(severity, line, **more):
        return {"query_name": severity, "query_id": severity, "severity": severity, "files": [{"file_name": "a", "line": line, **more}]}
    findings = parse_iac_tool_output([query("INFO", 1), query("TRACE", 2), query("LOW", 3), query("INFO", 4, ignored="suppressed")], mock_metadata)
    assert {f["line_number"]: (f["severity"], f["ignored"]) for f in findings} == {
        1: ("INFO", "informative"), 2: ("INFO", "informative"), 3: ("LOW", None), 4: ("INFO", "suppressed")}
    assert report_ignored(findings) == count_findings_at_or_above(findings, FailOn.LOW) == 1
