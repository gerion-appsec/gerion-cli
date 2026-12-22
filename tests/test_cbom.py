import importlib
import json
import stat

import pytest
from typer.testing import CliRunner

from gerion_cli.api import client
from gerion_cli.main import app
from gerion_cli.tools import Cbom, ToolError, run_cbom_tool
from gerion_cli.tools.cbom import parse_cbom_tool_output

scan_all_module = importlib.import_module("gerion_cli.commands.scan_all")
cbom_module = importlib.import_module("gerion_cli.commands.cbom_scan")

runner = CliRunner()
API = ["--api-url", "https://api.example.com", "--api-key", "secret"]
SOURCE_TEXT = "os.environ.get('ALG', 'hunter2')"


def _document(scanned="3", failed="0", names=("MD5", "RSA-2048")):
    return {
        "bomFormat": "CycloneDX",
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "gerion-cbom", "version": "0.9.0"}]},
            "properties": [{"name": "gerion:cbom:files-scanned", "value": scanned},
                           {"name": "gerion:cbom:files-failed", "value": failed},
                           {"name": "gerion:cbom:walk-errors", "value": "0"},
                           {"name": "gerion:cbom:jws-none", "value": "a.py:7"}]},
        "components": [{"type": "library", "name": "lib"}, *(
            {"type": "cryptographic-asset", "bom-ref": name, "name": name,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
             "evidence": {"occurrences": [
                 {"location": "a.py", "line": 3, "symbol": "new", "additionalContext": SOURCE_TEXT},
                 {"location": "b.py", "line": 9}]}} for name in names)]}


def _report(names=("MD5", "RSA-2048")):
    results = {"MD5": ("weak", None), "RSA-2048": ("quantum-vulnerable", 2030)}
    return {"policy": {"profile": "nist-ir-8547", "sha256": "0"},
            "verdicts": [{"bom-ref": name, "result": results[name][0], "reason": "because", "deadline": results[name][1]}
                         for name in names]}


def _cbom(names=("MD5", "RSA-2048"), **coverage):
    document = _document(names=names, **coverage)
    return Cbom(parse_cbom_tool_output(document, _report(names)), document)


@pytest.fixture
def fake_tool(monkeypatch):
    def apply(result=None):
        def run(code_path, timeout=180, name=None):
            if isinstance(result, Exception):
                raise result
            return result or _cbom()
        monkeypatch.setattr(cbom_module, "run_cbom_tool", run)
        monkeypatch.setitem(scan_all_module.CBOM_CONFIG, "tool_runner", run)
        monkeypatch.setattr(scan_all_module, "cbom_tool_installed", lambda: True)
        monkeypatch.setattr(scan_all_module, "SCAN_CONFIGS", [{
            "scan_type": "Secrets", "tool_name": "Gitleaks", "tool_runner": lambda *a, **k: [{}],
            "tool_parser": lambda *a: [{"finding_id": "1", "severity": "LOW", "title": "t"}]}])
    return apply


@pytest.fixture
def uploads(monkeypatch):
    sent = []

    class Response:
        status_code = 201

    def post(url, token, data):
        sent.append((url, json.loads(json.dumps(data))))
        return Response

    monkeypatch.setattr(client, "_post", post)
    monkeypatch.setattr(client, "_get_token", lambda *a: "jwt")
    return sent


# --- the tool ---

FAKE_TOOL = """#!/bin/sh
echo "$@" >> "$CALLS"
if [ "$1" = scan ]; then
  cp "$DOCUMENT" "$5"; exit ${SCAN_EXIT:-0}
fi
cp "$REPORT" "$8"; exit ${CHECK_EXIT:-0}
"""


@pytest.fixture
def tool_on_path(tmp_path, monkeypatch):
    script = tmp_path / "gerion-cbom"
    script.write_text(FAKE_TOOL)
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("CALLS", str(tmp_path / "calls"))
    for variable, content in (("DOCUMENT", _document()), ("REPORT", _report())):
        (tmp_path / variable).write_text(json.dumps(content))
        monkeypatch.setenv(variable, str(tmp_path / variable))
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("check_exit", ["0", "4"])
def test_scan_and_check(tool_on_path, monkeypatch, check_exit):
    monkeypatch.setenv("CHECK_EXIT", check_exit)
    assert run_cbom_tool("https://host/repo", name="shop") == _cbom()
    scan, check = (tool_on_path / "calls").read_text().splitlines()
    # A directory, never something that gerion-cbom would clone
    assert scan.startswith(f"scan {tool_on_path}/https:/host/repo -q -o ") and scan.endswith(" --name=shop")
    assert "-p nist-ir-8547 -f json" in check


@pytest.mark.parametrize("variable", ["SCAN_EXIT", "CHECK_EXIT"])
def test_a_failed_tool_is_never_an_empty_inventory(tool_on_path, monkeypatch, variable):
    monkeypatch.setenv(variable, "1")
    with pytest.raises(ToolError):
        run_cbom_tool(".")


# --- the translation ---

def test_translation():
    inventory = parse_cbom_tool_output(_document(), _report(["MD5"]))
    assets = inventory.pop("assets")
    assert inventory == {
        "tool_version": "0.9.0", "profile": "nist-ir-8547", "policy_sha256": "0",
        "files_scanned": 3, "files_failed": 0, "walk_errors": 0,
        "jwt_warnings": [{"kind": "none", "location": "a.py:7"}]}
    assert assets[0] == {
        "ref": "MD5", "name": "MD5", "asset_type": "algorithm", "primitive": "hash", "verdict": "weak",
        "reason": "because", "deadline": None, "algorithms": [],
        "occurrences": [{"location": "a.py", "line": 3, "symbol": "new"}, {"location": "b.py", "line": 9, "symbol": None}]}
    assert (assets[1]["name"], assets[1]["verdict"]) == ("RSA-2048", "na")


def test_the_algorithms_of_keys_and_certificates():
    document = _document()
    document["components"] += [
        {"bom-ref": "key", "name": "key", "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "RSA-2048"}}},
        {"bom-ref": "cert", "name": "cert", "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
            "signatureAlgorithmRef": "MD5", "subjectPublicKeyRef": "key"}}},
        {"bom-ref": "orphan", "name": "orphan", "cryptoProperties": {
            "assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "missing"}}},
    ]
    assets = {asset["ref"]: asset for asset in parse_cbom_tool_output(document, _report())["assets"]}
    assert (assets["key"]["algorithms"], assets["key"]["primitive"]) == (["RSA-2048"], "public-key")
    assert assets["cert"]["algorithms"] == ["MD5", "RSA-2048"]
    assert assets["orphan"]["algorithms"] == [] and assets["orphan"]["occurrences"] == []


@pytest.mark.parametrize("document, report", [
    ({}, _report()), (_document(names=["MD5"]), _report()), (_document(scanned="many"), _report()), (_document(), {}),
    ({**_document(), "components": ["x"]}, _report()),
])
def test_an_unexpected_format_is_an_error(document, report):
    with pytest.raises(ToolError, match="unexpected document"):
        parse_cbom_tool_output(document, report)


# --- cbom-scan ---

def test_table(fake_tool, tmp_path):
    fake_tool()
    result = runner.invoke(app, ["cbom-scan", str(tmp_path)])
    assert result.exit_code == 0
    assert result.stdout.index("MD5") < result.stdout.index("RSA-2048")
    assert "2030" in result.stdout and "a.py:3 +1" in result.stdout


def test_the_upload_has_no_source_text(fake_tool, uploads, tmp_path):
    fake_tool()
    assert runner.invoke(app, ["cbom-scan", str(tmp_path), *API]).exit_code == 0
    [(url, data)] = uploads
    assert url == "https://api.example.com/api/v1/cbom"
    assert "hunter2" not in json.dumps(data)
    assert data["document"]["components"][1]["evidence"]["occurrences"] == [
        {"location": "a.py", "line": 3, "symbol": "new"}, {"location": "b.py", "line": 9}]
    assert data["inventory"] == _cbom().inventory


def test_the_file_is_the_complete_document(fake_tool, uploads, tmp_path):
    fake_tool()
    output = tmp_path / "cbom.json"
    assert runner.invoke(app, ["cbom-scan", str(tmp_path), "-o", str(output), *API]).exit_code == 0
    assert json.loads(output.read_text()) == _cbom().document
    assert uploads == []


@pytest.mark.parametrize("cbom, message", [
    (_cbom(names=(), scanned="0"), "no Java, Kotlin or Python code"),
    (_cbom(failed="2"), "Partial cryptographic inventory: 2 files"),
])
def test_what_was_not_scanned_is_said(fake_tool, tmp_path, cbom, message):
    fake_tool(cbom)
    assert message in " ".join(runner.invoke(app, ["cbom-scan", str(tmp_path)]).output.split())


def test_exit_codes(fake_tool, uploads, tmp_path, monkeypatch):
    fake_tool(ToolError("boom"))
    assert runner.invoke(app, ["cbom-scan", str(tmp_path)]).exit_code == 1
    fake_tool()
    monkeypatch.setattr(client, "_get_token", lambda *a: None)
    assert runner.invoke(app, ["cbom-scan", str(tmp_path), *API]).exit_code == 4


# --- scan-all ---

def test_scan_all_uploads_the_cbom_apart_from_the_findings(fake_tool, uploads, tmp_path):
    fake_tool()
    result = runner.invoke(app, ["scan-all", str(tmp_path), "--fail-on", "high", *API])
    assert result.exit_code == 0  # weak cryptography is not a finding
    assert [url.rsplit("/", 1)[1] for url, _ in uploads] == ["findings", "cbom"]
    assert "Completed scans: Secrets, CBOM" in result.output and "Cryptographic assets: 2" in result.output


def test_scan_all_json(fake_tool, tmp_path):
    fake_tool()
    result = runner.invoke(app, ["scan-all", str(tmp_path), "--format", "json"])
    data = json.loads(result.stdout)
    assert len(data["findings"]) == 1
    assert data["cbom"] == _cbom()._asdict()


def test_scan_all_without_the_tool(fake_tool, tmp_path, monkeypatch):
    fake_tool()
    monkeypatch.setattr(scan_all_module, "cbom_tool_installed", lambda: False)
    result = runner.invoke(app, ["scan-all", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    assert "CBOM scan skipped" in result.stderr
    assert "cbom" not in json.loads(result.stdout)


def test_scan_all_with_a_failed_cbom_keeps_the_findings(fake_tool, tmp_path):
    fake_tool(ToolError("boom"))
    result = runner.invoke(app, ["scan-all", str(tmp_path), "--format", "json"])
    assert result.exit_code == 1
    assert len(json.loads(result.stdout)["findings"]) == 1
    assert "1 of 2 scans failed: CBOM" in result.stderr


def test_scan_all_without_the_inventory(fake_tool, uploads, tmp_path, monkeypatch):
    fake_tool(ToolError("it must not run"))
    assert runner.invoke(app, ["scan-all", str(tmp_path), "--no-cbom", *API]).exit_code == 0
    monkeypatch.setenv("GERION_CBOM", "false")
    assert runner.invoke(app, ["scan-all", str(tmp_path), *API]).exit_code == 0
    assert [url.rsplit("/", 1)[1] for url, _ in uploads] == ["findings", "findings"]
