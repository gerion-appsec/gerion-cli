"""
Secrets detection tool integration.
"""
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from gerion_cli.tools._runner import CONFIG_DIR, ToolError, path_arg, run_tool
from gerion_cli.tools.suppressions import EXAMPLE, REVIEW, add_suppressed

_CONFIG = (CONFIG_DIR / "gitleaks.toml").read_text(encoding="utf-8")
_CONNECTION_RULE = "connection-string-password"
_KEY_LABEL = re.compile(r"-----[^-]*-----")
# Between the lines of a key: their end, written or real, and the quotes of a language
_LINE_BREAK = re.compile(r"""[\s"'+,]*(?:\\[nr]|[\r\n])[\s"'+,]*""")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/]{40}")


def is_example(leak: dict[str, Any]) -> bool:
    """
    Whether it cannot be a secret: the header of a private key without a key.

    Never by how a value looks ("test", "changeme"): those are passwords that people use.
    """
    if leak.get("RuleID") != "private-key":
        return False
    return not _KEY_BODY.search(_LINE_BREAK.sub("", _KEY_LABEL.sub("|", leak.get("Match") or "")))


def _is_for_review(leak: dict[str, Any]) -> bool:
    """A name without a domain is a container or a machine of the same network, or the "host" of an explanation."""
    return leak.get("RuleID") == _CONNECTION_RULE and not re.search(r"[.\]]", leak["Match"].rpartition("@")[2])


def _repository_config(code_path: str) -> str | None:
    """The configuration that Gitleaks would take by itself."""
    if configured := os.environ.get("GITLEAKS_CONFIG"):
        return os.path.abspath(configured)
    path = os.path.join(os.path.abspath(code_path), ".gitleaks.toml")
    return path if os.path.isfile(path) else None


def _write_config(directory: str, extended: str | None = None) -> str:
    path = Path(directory) / "gitleaks.toml"
    path.write_text(_CONFIG.replace("useDefault = true", f"path = {json.dumps(extended)}", 1) if extended else _CONFIG)
    return str(path)


def _run_gitleaks(code_path: str, timeout: int, *options: str) -> list[dict[str, Any]]:
    # --exit-code 0: leaks found is still exit 0; any other code is an error.
    data = run_tool(
        "gitleaks",
        lambda report_path: [
            "gitleaks", "dir", path_arg(code_path), "--exit-code", "0", "-f", "json", "-r", report_path, *options
        ],
        timeout=timeout,
    )
    if not isinstance(data, list):
        raise ToolError("gitleaks wrote an unexpected report (expected a JSON list).")
    return data


def _run_unrestricted(code_path: str, timeout: int) -> list[dict[str, Any]]:
    """Without the configuration, the ignore files or the comments of the repository."""
    absolute = os.path.abspath(code_path)
    with tempfile.TemporaryDirectory(prefix="gerion-") as directory:
        config = _write_config(directory)
        # Gitleaks always obeys a .gitleaksignore in the scanned directory. Its lines carry the path of
        # each leak: under a directory with a random name none of them matches
        parent = Path(directory) / "code"
        parent.symlink_to(os.path.dirname(absolute))
        scanned = os.path.join(parent, os.path.basename(absolute))
        leaks = _run_gitleaks(
            scanned, timeout, "--config", config, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", directory
        )
    for leak in leaks:
        relative = os.path.relpath(leak["File"], scanned)
        leak["File"] = code_path if relative == "." else os.path.normpath(os.path.join(code_path, relative))
    return leaks


def run_secrets_tool(code_path: str, timeout: int = 180) -> list[dict[str, Any]]:
    """Run Gitleaks and return its findings list. Raises ToolError on failure."""
    with tempfile.TemporaryDirectory(prefix="gerion-") as directory:
        visible = _run_gitleaks(code_path, timeout, "--config", _write_config(directory, _repository_config(code_path)))
    leaks = add_suppressed(
        "Gitleaks", visible, lambda: _run_unrestricted(code_path, timeout),
        key=lambda leak: (os.path.normpath(leak["File"]), leak["RuleID"], leak["StartLine"], leak["Secret"]),
    )
    for leak in leaks:
        if "ignored" not in leak and (reason := EXAMPLE if is_example(leak) else REVIEW if _is_for_review(leak) else None):
            leak["ignored"] = reason
    return leaks
