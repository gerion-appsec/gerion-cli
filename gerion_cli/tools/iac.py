"""
IaC (Infrastructure as Code) scan tool integration.
"""
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from gerion_cli.tools._runner import ToolError, path_arg, run_tool
from gerion_cli.tools.generic_secrets import is_for_review
from gerion_cli.tools.suppressions import SUPPRESSED, add_suppressed, repository_files

# KICS cannot be told to ignore its comments (kics-scan ignore, ignore-line, disable=...)
_COMMENT, _NEUTRAL_COMMENT = b"kics-scan", b"kics_scan"
_COMMENT_SUFFIXES = {"", ".tf", ".tfvars", ".yaml", ".yml", ".json", ".dockerfile", ".bicep", ".proto", ".cfg", ".conf", ".ini"}
_MAX_BYTES = 5 * 1024 ** 2
# What another scanner of the CLI already says. The names are those of KICS
_REPEATED_QUERIES = {
    "Unpinned Actions Full Length Commit SHA": "555ab8f9-2001-455e-a077-f2d0f41e2fb9",  # The SAST rules
    # Gitleaks. The generic ones stay: it rarely finds the same passwords, nor a private key in base64
    "Asymmetric private key": "51b5b840-cd0c-4556-98a7-fe5f4def80cf",
    "AWS Access Key": "76c0bcde-903d-456e-ac13-e58c34987852",
    "Slack Webhook": "ccde326f-ebc7-4772-8ad5-de66e90a8cc3",
    "Slack Token": "7908a9e3-5cac-41b1-b514-5f6d82ce02d5",
    "MSTeams Webhook": "d6214dca-a31b-425f-bcf7-f4faa772a1c0",
    "Stripe API Key": "6abcae17-b175-4698-a9a5-b07661974749",
    "Stripe Restricted API Key": "54274b18-bfac-47ce-afd1-0f05bc3e3b59",
    "Google API Key": "e9856348-4069-4ac0-bd91-415f6a7b84a4",
    "SendGrid API Key": "8a879bc7-6f82-40fd-bb48-74d25d557fe8",
    # As the generic rule of Gitleaks, that is not used either
    "Generic API Key": "74736dd1-dd11-4139-beb6-41cd43a50317",
}


def _kics_command(paths: list[str], report_path: str, queries_path: str | None, config: str | None = None) -> list[str]:
    # KICS takes the report directory and the file name without extension separately.
    report_dir, report_file = os.path.split(report_path)
    command = [
        "kics", "scan",
        *(option for path in paths for option in ("--path", path_arg(path))),
        "--output-path", report_dir,
        "--output-name", os.path.splitext(report_file)[0],
        "--report-formats", "json",
        "--ignore-on-exit", "results",  # Exit 0 even if findings found; errors still exit non-zero
        "--exclude-queries", ",".join(_REPEATED_QUERIES.values()),
        "--no-color",
        "--ci",
    ]

    if config:
        command.extend(["--config", config])

    # Priority:
    # 1. Explicitly passed queries_path
    # 2. auto-detection relative to binary
    if queries_path:
        command.extend(["--queries-path", queries_path])
    else:
        kics_bin_dir = os.path.dirname(os.path.realpath(shutil.which("kics") or "kics"))
        potential_queries_path = os.path.join(kics_bin_dir, 'assets', 'queries')
        if os.path.exists(potential_queries_path):
            command.extend(["--queries-path", potential_queries_path])
    return command


def _run_kics(paths: list[str], timeout: int, queries_path: str | None, config: str | None = None) -> list[dict[str, Any]]:
    # With --ignore-on-exit results KICS exits 0 with or without findings and 126 on
    # engine errors (missing path, missing queries, ...).
    data = run_tool(
        "kics", lambda report_path: _kics_command(paths, report_path, queries_path, config), timeout=timeout
    )
    if not isinstance(data, dict):
        raise ToolError("kics wrote an unexpected report (expected a JSON object).")
    return data.get('queries') or []


def _files_with_comments(code_path: str) -> dict[str, bytes]:
    """Path and content of the files that tell KICS to ignore something."""
    files = {}
    for path in repository_files(code_path):
        name = os.path.basename(path).lower()
        if os.path.splitext(name)[1] not in _COMMENT_SUFFIXES and "dockerfile" not in name:
            continue
        try:
            if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > _MAX_BYTES:
                continue
            content = Path(path).read_bytes()
        except OSError:
            continue
        if _COMMENT in content:
            files[path] = content
    return files


def _split_by_file(queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**query, "files": [file]} for query in queries for file in query.get("files") or []]


def _run_unrestricted(
    code_path: str, commented: dict[str, bytes], timeout: int, queries_path: str | None
) -> list[dict[str, Any]]:
    """Without the configuration of the repository, and with the files that have comments again, now without effect."""
    with tempfile.TemporaryDirectory(prefix="gerion-") as directory:
        config = Path(directory) / "kics.json"
        config.write_text("{}")
        copies = os.path.join(os.path.realpath(directory), "code")
        for path, content in commented.items():
            copy = Path(copies, os.path.relpath(path, code_path) if path != code_path else os.path.basename(path))
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(content.replace(_COMMENT, _NEUTRAL_COMMENT))
        found = _split_by_file(_run_kics(
            [code_path, *([copies] if commented else [])], timeout, queries_path, str(config)
        ))
    base = os.path.dirname(code_path) if os.path.isfile(code_path) else code_path
    for query in found:
        [file] = query["files"]
        real = os.path.realpath(file["file_name"])
        if real.startswith(copies + os.sep):
            file["file_name"] = os.path.normpath(os.path.join(base, os.path.relpath(real, copies)))
    return found


def _mark_for_review(queries: list[dict[str, Any]], code_path: str) -> list[dict[str, Any]]:
    base = os.path.dirname(code_path) if os.path.isfile(code_path) else code_path
    for query in queries:
        for file in query.get("files") or []:
            path = file["file_name"]
            if is_for_review(query["query_name"], path, os.path.relpath(path, base), file.get("line", 0)):
                file["review"] = True
    return queries


def run_iac_tool(code_path: str, timeout: int = 180, queries_path: str | None = None) -> list[dict[str, Any]]:
    """Run KICS and return its `queries` list. Raises ToolError on failure."""
    queries = _run_kics([code_path], timeout, queries_path)
    commented = _files_with_comments(code_path)
    if not commented and not os.path.exists(os.path.join(code_path, "kics.config")):
        return _mark_for_review(queries, code_path)
    found = add_suppressed(
        "KICS", _split_by_file(queries), lambda: _run_unrestricted(code_path, commented, timeout, queries_path),
        key=lambda query: (os.path.realpath(query["files"][0]["file_name"]), query["query_id"], query["files"][0]["line"]),
    )
    return _mark_for_review([
        {**query, "files": [{**query["files"][0], "ignored": SUPPRESSED}]} if "ignored" in query else query for query in found
    ], code_path)
