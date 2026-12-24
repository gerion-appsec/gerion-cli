"""
Secrets detection tool integration.
"""
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from gerion_cli.tools._runner import ToolError, path_arg, run_tool
from gerion_cli.tools.suppressions import EXAMPLE, add_suppressed

# The configuration of Gitleaks by itself
_OWN_CONFIG = "[extend]\nuseDefault = true\n"

# It takes any text next to the word "key" or "token" for a secret, and it is nearly always wrong
_RETIRED_RULES = {"generic-api-key"}
# An old Sourcegraph token is 40 hexadecimal digits: so is any git commit, and nothing tells them apart
_COMMIT_LIKE = re.compile(r"[0-9a-fA-F]{40}")
_KEY_LABEL = re.compile(r"-----[^-]*-----")
# Between the lines of a key: their end, written or real, and the quotes of a language
_LINE_BREAK = re.compile(r"""[\s"'+,]*(?:\\[nr]|[\r\n])[\s"'+,]*""")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/]{40}")


def _is_retired(leak: dict[str, Any]) -> bool:
    rule = leak.get("RuleID")
    return rule in _RETIRED_RULES or (
        rule == "sourcegraph-access-token" and bool(_COMMIT_LIKE.fullmatch(leak.get("Secret") or ""))
    )


def is_example(leak: dict[str, Any]) -> bool:
    """
    Whether it cannot be a secret: the header of a private key without a key.

    Never by how a value looks ("test", "changeme"): those are passwords that people use.
    """
    if leak.get("RuleID") != "private-key":
        return False
    return not _KEY_BODY.search(_LINE_BREAK.sub("", _KEY_LABEL.sub("|", leak.get("Match") or "")))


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
        config = Path(directory) / "gitleaks.toml"
        config.write_text(_OWN_CONFIG)
        # Gitleaks always obeys a .gitleaksignore in the scanned directory. Its lines carry the path of
        # each leak: under a directory with a random name none of them matches
        parent = Path(directory) / "code"
        parent.symlink_to(os.path.dirname(absolute))
        scanned = os.path.join(parent, os.path.basename(absolute))
        leaks = _run_gitleaks(
            scanned, timeout, "--config", str(config), "--ignore-gitleaks-allow", "--gitleaks-ignore-path", directory
        )
    for leak in leaks:
        relative = os.path.relpath(leak["File"], scanned)
        leak["File"] = code_path if relative == "." else os.path.normpath(os.path.join(code_path, relative))
    return leaks


def run_secrets_tool(code_path: str, timeout: int = 180) -> list[dict[str, Any]]:
    """Run Gitleaks and return its findings list. Raises ToolError on failure."""
    leaks = add_suppressed(
        "Gitleaks", _run_gitleaks(code_path, timeout), lambda: _run_unrestricted(code_path, timeout),
        key=lambda leak: (os.path.normpath(leak["File"]), leak["RuleID"], leak["StartLine"], leak["Secret"]),
    )
    return [
        {**leak, "ignored": EXAMPLE} if "ignored" not in leak and is_example(leak) else leak
        for leak in leaks if not _is_retired(leak)
    ]
