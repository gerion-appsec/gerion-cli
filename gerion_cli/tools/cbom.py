"""
Cryptographic inventory (CBOM) tool integration.

gerion-cbom is AGPL-3.0: it runs as a separate program and must never be imported.
"""
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

from gerion_cli.tools._runner import ToolError, run_tool

TOOL = "gerion-cbom"
POLICY_PROFILE = "nist-ir-8547"


class Cbom(NamedTuple):
    document: dict[str, Any]
    """The CycloneDX document."""
    report: dict[str, Any]
    """The verdict of the policy on each asset of the document."""


def cbom_tool_installed() -> bool:
    return shutil.which(TOOL) is not None


def run_cbom_tool(code_path: str, timeout: int = 180, name: str | None = None) -> Cbom:
    """
    Run gerion-cbom, which finds the cryptography, and then its policy. Raises ToolError on failure.

    Args:
        name: Name of the application in the document; by default, the scanned directory.
    """
    # Absolute: gerion-cbom clones an argument that looks like a URL
    target = os.path.abspath(code_path)
    options = [f"--name={name}"] if name else []
    document = run_tool(TOOL, lambda report: [TOOL, "scan", target, "-q", "-o", report, *options], timeout=timeout)
    if not isinstance(document, dict) or not isinstance(document.get("components", []), list):
        raise ToolError("gerion-cbom wrote an unexpected document (expected a CycloneDX object).")

    with tempfile.TemporaryDirectory(prefix="gerion-") as directory:
        cbom_path = Path(directory) / "cbom.json"
        cbom_path.write_text(json.dumps(document), encoding="utf-8")
        # Exit code 4: the policy denies at least one asset
        report = run_tool(
            TOOL,
            lambda report: [TOOL, "check", str(cbom_path), "-p", POLICY_PROFILE, "-f", "json", "-o", report],
            timeout=timeout,
            ok_exit_codes=(0, 4),
        )
    if not isinstance(report, dict) or not isinstance(report.get("verdicts"), list):
        raise ToolError("gerion-cbom wrote an unexpected policy report.")
    report.pop("cbom", None)  # the temporary path
    return Cbom(document, report)
