"""
SCA (Software Component Analysis) tool integration.
"""
import tempfile
from typing import Any

from gerion_cli.tools._runner import ToolError, path_arg, run_tool
from gerion_cli.tools.suppressions import add_suppressed, has_file
from gerion_cli.tools.unchecked import report_unchecked

# osv-scanner: 0 = no vulnerabilities, 1 = vulnerabilities found,
# 128 = no package sources found (no report written), 127 = error.
OSV_OK_EXIT_CODES = (0, 1)
OSV_NO_PACKAGES_EXIT_CODE = 128


def _run_osv_scanner(code_path: str, timeout: int, *options: str) -> list[dict[str, Any]]:
    data = run_tool(
        "osv-scanner",
        lambda report_path: [
            "osv-scanner", "scan",
            "--no-resolve",
            "--all-packages",  # Also those it could not look up
            "--format", "json",
            "--output-file", report_path,
            *options,
            "-r",  # Recursive scan
            path_arg(code_path),
        ],
        timeout=timeout,
        ok_exit_codes=OSV_OK_EXIT_CODES,
        no_report_exit_codes=(OSV_NO_PACKAGES_EXIT_CODE,),
    )
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ToolError("osv-scanner wrote an unexpected report (expected a JSON object).")
    return data.get('results') or []


def _vulnerable(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The results without the packages that have no vulnerabilities."""
    kept = [
        {**result, "packages": [package for package in result.get("packages") or [] if package.get("vulnerabilities")]}
        for result in results
    ]
    return [result for result in kept if result["packages"]]


def _split_by_package(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {**result, "packages": [package]}
        for result in results for package in result.get("packages") or [] if package.get("vulnerabilities")
    ]


def run_sca_tool(code_path: str, timeout: int = 180) -> list[dict[str, Any]]:
    """Run OSV-Scanner and return its `results` list. Raises ToolError on failure."""
    everything = _run_osv_scanner(code_path, timeout)
    report_unchecked(code_path, everything)
    results = _vulnerable(everything)
    if not has_file(code_path, "osv-scanner.toml"):
        return results
    with tempfile.NamedTemporaryFile(prefix="gerion-", suffix=".toml") as empty:
        # A package is hidden when all its vulnerabilities are: with only some, its finding is still there
        return add_suppressed(
            "OSV-Scanner", _split_by_package(results),
            lambda: _split_by_package(_run_osv_scanner(code_path, timeout, "--config", empty.name)),
            key=lambda result: (result["source"]["path"], result["packages"][0]["package"]["name"],
                                result["packages"][0]["package"].get("version")),
        )
