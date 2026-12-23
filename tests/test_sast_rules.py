import importlib
import json
import shutil

import pytest
from typer.testing import CliRunner

from gerion_cli.main import app
from gerion_cli.tools import _runner, sast
from gerion_cli.tools.parser import parse_sast_tool_output
from gerion_cli.tools.sast import BUNDLED_RULES_DIR, REGISTRY_WARNING, run_sast_tool

needs_opengrep = pytest.mark.skipif(not shutil.which("opengrep"), reason="opengrep is not installed")


@pytest.fixture
def opengrep_argv(monkeypatch):
    """Capture the opengrep command instead of running it."""
    captured = {}

    def fake_run_tool(tool, build_command, timeout, **kwargs):
        captured["argv"] = build_command("/tmp/report.json")
        return {"results": []}

    monkeypatch.setattr(sast, "run_tool", fake_run_tool)
    return captured


def _config(argv):
    return argv[argv.index("--config") + 1]


def test_bundled_rules_are_the_default(opengrep_argv):
    run_sast_tool(".")
    assert _config(opengrep_argv["argv"]) == str(BUNDLED_RULES_DIR / "rules.json")


def test_registry_is_opt_in_and_warns_about_its_licence(opengrep_argv, monkeypatch):
    warnings = []
    monkeypatch.setattr(sast, "warning", warnings.append)
    run_sast_tool(".", rules="registry")
    assert _config(opengrep_argv["argv"]) == "auto"
    assert warnings == [REGISTRY_WARNING]
    assert "internal business purposes" in REGISTRY_WARNING


def test_custom_rules_path(opengrep_argv, tmp_path):
    rules = tmp_path / "my-rules.yml"
    rules.write_text("rules: []\n")
    run_sast_tool(".", rules=str(rules))
    assert _config(opengrep_argv["argv"]) == str(rules)


def test_unknown_rules_value_fails_closed(opengrep_argv):
    with pytest.raises(_runner.ToolError, match="neither 'gerion', 'registry'"):
        run_sast_tool(".", rules="no-such-ruleset")
    assert "argv" not in opengrep_argv


def test_the_bundle_ships_with_its_licences():
    manifest = json.loads((BUNDLED_RULES_DIR / "manifest.json").read_text())
    assert manifest["rules"] > 0
    for name in ("LICENSE", "NOTICE", "LICENSES/MIT.txt", "LICENSES/Apache-2.0.txt"):
        assert (BUNDLED_RULES_DIR / name).is_file(), name
    rules = json.loads((BUNDLED_RULES_DIR / "rules.json").read_text())["rules"]
    assert len(rules) == manifest["rules"]
    for rule in rules:
        assert rule["metadata"]["gerion"]["license"] in ("MIT", "Apache-2.0"), rule["id"]


def test_scan_all_passes_the_rules_option_to_sast_only(monkeypatch):
    # The package re-exports the command function under the module's name
    scan_all = importlib.import_module("gerion_cli.commands.scan_all")

    seen = {}

    def runner(scan_type):
        def run(code_path, timeout, **options):
            seen[scan_type] = options
            return []
        return run

    configs = [{**c, "tool_runner": runner(c["scan_type"])} for c in scan_all.SCAN_CONFIGS]
    monkeypatch.setattr(scan_all, "SCAN_CONFIGS", configs)
    result = CliRunner().invoke(app, ["scan-all", ".", "--sast-rules", "registry", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert seen["SAST"] == {"rules": "registry"}
    assert seen["SCA"] == seen["Secrets"] == seen["IaC"] == {}


def test_every_bundled_rule_has_a_title_and_a_fix():
    rules = json.loads(sast.BUNDLED_RULES_FILE.read_text())["rules"]
    assert [r["id"] for r in rules if not (r["metadata"]["gerion"].get("title") and r["metadata"]["gerion"].get("fix"))] == []


def test_a_rule_without_a_title_is_called_by_its_id(mock_metadata):
    [finding] = parse_sast_tool_output(
        [{"check_id": "acme.no-eval", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR", "message": "m"}}],
        mock_metadata,
    )
    assert finding["title"] == finding["rule_id"] == "acme.no-eval"
    assert finding["mitigation"] == "Follow the advice in the description."


def test_cvss_style_severities_keep_their_level(mock_metadata):
    findings = parse_sast_tool_output(
        [{"check_id": f"r.{s}", "path": "a.py", "start": {"line": i}, "extra": {"severity": s, "message": "m"}}
         for i, s in enumerate(["HIGH", "MEDIUM", "LOW", "CRITICAL", "ERROR", "WARNING", "INFO"], start=1)],
        mock_metadata,
    )
    assert [f["severity"] for f in findings] == ["HIGH", "MEDIUM", "LOW", "CRITICAL", "HIGH", "MEDIUM", "LOW"]


@needs_opengrep
def test_bundled_rules_run_offline_with_opengrep(tmp_path, mock_metadata):
    app_file = tmp_path / "app.py"
    app_file.write_text('def view(cursor, name):\n    cursor.execute("SELECT * FROM t WHERE n = \'%s\'" % name)\n')
    results = run_sast_tool(str(tmp_path))
    assert "gerion.python.sqli.string-built-query" in [r["check_id"] for r in results]
    [finding] = [f for f in parse_sast_tool_output(results, mock_metadata)
                 if f["rule_id"] == "gerion.python.sqli.string-built-query"]
    assert finding["title"] == "SQL query built from strings"
    assert finding["mitigation"].startswith("Pass the values as query parameters.")


@needs_opengrep
def test_ids_of_custom_rules_do_not_include_where_the_rules_are(tmp_path, monkeypatch):
    rules = tmp_path / "rules" / "python"
    rules.mkdir(parents=True)
    (rules / "r.yml").write_text(
        "rules:\n- {id: acme.no-eval, languages: [python], severity: ERROR, message: m, pattern: eval(...)}\n"
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.py").write_text("eval(x)\n")
    for cwd, config in ((project, tmp_path / "rules"), (tmp_path, "rules"), (project, "../rules")):
        monkeypatch.chdir(cwd)
        [result] = run_sast_tool(str(project), rules=str(config))
        assert result["check_id"] == "python.acme.no-eval"
    [result] = run_sast_tool(str(project), rules=str(rules / "r.yml"))
    assert result["check_id"] == "acme.no-eval"


def _scan_reporting(monkeypatch, scanned, **options):
    """Warnings of a scan whose Opengrep report lists these files."""
    warnings = []
    monkeypatch.setattr(sast, "warning", warnings.append)
    monkeypatch.setattr(sast, "run_tool", lambda *args, **kwargs: {"results": [], "paths": {"scanned": scanned}})
    run_sast_tool(".", **options)
    return warnings


def test_languages_without_rules_are_named(monkeypatch):
    [message] = _scan_reporting(monkeypatch, ["a.py", "src/Main.kt", "build.gradle.kts", "lib/b.RB", "README.md"])
    assert "Kotlin (2 files), Ruby (1 file)" in message
    assert "Python" not in message


def test_the_list_of_languages_without_rules_matches_the_bundle():
    rules = json.loads((BUNDLED_RULES_DIR / "rules.json").read_text())["rules"]
    covered = {language for rule in rules for language in rule["languages"]}
    assert not covered & {name.lower() for name in sast.LANGUAGES_WITHOUT_RULES.values()}


def test_no_warning_when_every_language_has_rules(monkeypatch):
    assert _scan_reporting(monkeypatch, ["a.py", "b.ts", "c.java", "Dockerfile"]) == []


def test_no_language_warning_with_other_rules(monkeypatch, tmp_path):
    assert _scan_reporting(monkeypatch, ["a.rb"], rules=str(tmp_path)) == []


@needs_opengrep
def test_opengrep_reports_the_files_of_languages_without_rules(tmp_path, monkeypatch):
    warnings = []
    monkeypatch.setattr(sast, "warning", warnings.append)
    (tmp_path / "Main.kt").write_text("fun main() {}\n")
    run_sast_tool(str(tmp_path))
    assert len(warnings) == 1 and "Kotlin (1 file)" in warnings[0]


@needs_opengrep
def test_bundled_rules_cover_javascript(tmp_path):
    (tmp_path / "app.ts").write_text(
        "app.get('/ping', (req, res) => {\n  exec('ping ' + req.query.host)\n})\n"
    )
    results = run_sast_tool(str(tmp_path))
    assert "gerion.javascript.injection.request-to-shell" in [r["check_id"] for r in results]
