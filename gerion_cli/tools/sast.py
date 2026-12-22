import json
import os
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any

from gerion_cli.core import info, warning
from gerion_cli.tools._runner import ToolError, path_arg, run_tool

BUNDLED_RULES_DIR = Path(__file__).resolve().parent.parent / "sast_rules"
BUNDLED_RULES_FILE = BUNDLED_RULES_DIR / "rules.json"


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
    return {"version": data["version"], "rules": data["rules"]}


def resolve_rules_config(rules: str | None) -> str:
    """The value for `opengrep --config`: bundled rules, the Semgrep Registry, or a local path."""
    choice = (rules or SastRules.GERION).strip()
    if choice.lower() == SastRules.GERION:
        bundle = bundled_rules()
        info(f"SAST rules: gerion-rules {bundle['version']} ({bundle['rules']} rules, bundled)")
        return str(BUNDLED_RULES_FILE)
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


def _id_prefix(rules_dir: str) -> str:
    """The prefix that Opengrep gives to the ids of the rules directly in a directory."""
    if os.path.isabs(rules_dir):
        relative = os.path.relpath(rules_dir)
        if not relative.startswith(".."):
            rules_dir = relative
    return ".".join(part for part in Path(rules_dir).parts if part not in ("/", ".", ".."))


def _previous_path(path: str, code_path: str) -> str:
    """The path that the engine used up to 1.2 reported: the scanned path as it was given, plus the rest."""
    relative = os.path.relpath(path, code_path)
    if relative == ".":  # the scanned path is a file
        return code_path.removeprefix("./")
    return os.path.join(code_path, relative).removeprefix("./")


def _name_bundled_rules(results: list[dict[str, Any]], code_path: str) -> None:
    """
    Use the id a rule has in gerion-rules instead of one that depends on where the CLI is installed.
    Keep what 1.2 called the rule and the file: the parser derives previous_finding_id from them.
    """
    prefix = _id_prefix(str(BUNDLED_RULES_DIR))
    for item in results:
        rule = item["extra"]["metadata"].pop("gerion")
        item["check_id"] = rule["id"]
        item["previous_check_id"] = ".".join([prefix, rule["dir"].replace("/", "."), rule["id"]])
        item["previous_path"] = _previous_path(item["path"], code_path)


def _name_custom_rules(results: list[dict[str, Any]], rules_path: str) -> None:
    """Remove from the ids the location of the user's rules, which changes between machines."""
    prefix = _id_prefix(rules_path if os.path.isdir(rules_path) else os.path.dirname(rules_path))
    for item in results:
        item["previous_check_id"] = item["check_id"]
        if prefix:
            item["check_id"] = item["check_id"].removeprefix(prefix + ".")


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
    bundled = config == str(BUNDLED_RULES_FILE)
    # Without --error, opengrep exits 0 with or without findings; non-zero is a
    # failure (e.g. 2 when the rules cannot be fetched or the path does not exist).
    data = run_tool(
        "opengrep",
        lambda report_path: [
            "opengrep", "scan",
            # Opengrep's native engine starts much faster. gerion-rules checks that it accepts every
            # bundled rule; rules from elsewhere may need the default one (e.g. 'join' mode).
            *(["--experimental"] if bundled else []),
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
    results = data.get('results') or []
    if bundled:
        _name_bundled_rules(results, code_path)
    elif config != "auto":
        _name_custom_rules(results, config)
    return results
