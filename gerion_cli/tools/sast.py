import json
import os
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any

from gerion_cli.core import info, warning
from gerion_cli.tools._runner import ToolError, path_arg, run_tool

BUNDLED_RULES_DIR = Path(__file__).resolve().parent.parent / "sast_rules"


class SastRules(StrEnum):
    """Where Opengrep takes its rules from. Anything else given to --sast-rules is a path."""

    GERION = "gerion"
    REGISTRY = "registry"


REGISTRY_WARNING = (
    "SAST rules from the Semgrep Registry (--sast-rules registry). They are licensed under the "
    "Semgrep Rules License v1.0, which allows use only for your own internal business purposes and "
    "not as part of a service offered to others; check that your use complies. "
    "The rules are downloaded at scan time, so this needs internet access."
)


@cache
def bundled_rules() -> dict[str, Any]:
    """Version and size of the rules shipped with the CLI (gerion_cli/sast_rules/manifest.json)."""
    manifest = BUNDLED_RULES_DIR / "manifest.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ToolError(f"the bundled SAST rules are missing or damaged ({manifest}): {e}") from None
    return {"version": data["version"], "rules": data["rules"], "path": BUNDLED_RULES_DIR / "rules"}


def resolve_rules_config(rules: str | None) -> str:
    """The value for `opengrep --config`: bundled rules, the Semgrep Registry, or a local path."""
    choice = (rules or SastRules.GERION).strip()
    if choice.lower() == SastRules.GERION:
        bundle = bundled_rules()
        info(f"SAST rules: gerion-rules {bundle['version']} ({bundle['rules']} rules, bundled)")
        return str(bundle["path"])
    if choice.lower() == SastRules.REGISTRY:
        warning(REGISTRY_WARNING)
        return "auto"
    path = Path(os.path.expanduser(choice))
    if not path.exists():
        raise ToolError(
            f"--sast-rules '{choice}' is neither 'gerion', 'registry' nor an existing rules file or directory."
        )
    info(f"SAST rules: {path}")
    return path_arg(str(path))


def run_sast_tool(code_path: str, timeout: int = 180, rules: str | None = None) -> list[dict[str, Any]]:
    """
    Run SAST scan using Opengrep.
    Findings are enriched by plugins if available.

    Args:
        rules: 'gerion' (default, the bundled rules), 'registry' (Semgrep Registry,
            restrictive licence) or a path to a rules file or directory.

    Returns:
        list: opengrep results. Raises ToolError on failure.
    """
    config = resolve_rules_config(rules)
    # Without --error, opengrep exits 0 with or without findings; non-zero is a
    # failure (e.g. 2 when the rules cannot be fetched or the path does not exist).
    data = run_tool(
        "opengrep",
        lambda report_path: [
            "opengrep", "scan",
            "--config", config,
            "--json",
            "--output", report_path,
            "--disable-version-check",  # Optimization: skip version check for speed
            path_arg(code_path),
        ],
        timeout=timeout,
    )
    if not isinstance(data, dict):
        raise ToolError("opengrep wrote an unexpected report (expected a JSON object).")
    return data.get('results') or []
