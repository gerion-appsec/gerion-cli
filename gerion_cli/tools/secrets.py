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

_FILE_EXTENSIONS = (
    "ya?ml|json|js|mjs|cjs|ts|tsx|jsx|css|html?|py|rb|go|rs|java|kt|c|h|cc|cpp|cs|php|sh|sql|md|txt|toml|"
    "whl|jar|zip|gz|tgz|xz"
)
# 'app.js": "<checksum>"': the name of a file followed by a whole hexadecimal digest
_FILE_DIGEST = re.compile(
    rf"""(?i)\.(?:{_FILE_EXTENSIONS})["']?\s*[:=,]\s*["']?"""
    r"""(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})["'\s,;]*$"""
)
_KEY_WITHOUT_BODY = re.compile(
    r"""(?i)PRIVATE KEY(?: BLOCK)?-----\s*(?:\\n|\s)*[A-Z_ <>-]{4,60}(?:\\n|\s)*-----END|\.\.\.(?:\\n|\s)*-----END"""
)
_KEY_START = re.compile(r"(?i)BEGIN[ A-Z0-9_-]*PRIVATE KEY")
_KEY_LINE = re.compile(r"[A-Za-z0-9+/]{64}")


def is_example(leak: dict[str, Any]) -> bool:
    """
    Whether it cannot be a secret: the checksum of a file, or a value or key cut on purpose.

    Never by how a value looks ("test", "changeme"): those are passwords that people use.
    """
    match, rule = leak.get("Match") or "", leak.get("RuleID")
    if rule == "generic-api-key":
        return bool(_FILE_DIGEST.search(match)) or (leak.get("Secret") or "").endswith("...")
    # The match can run on into the next key: with a second one, or with a whole line of it, it is not cut
    return (
        rule == "private-key" and bool(_KEY_WITHOUT_BODY.search(match))
        and len(_KEY_START.findall(match)) == 1 and not _KEY_LINE.search(match)
    )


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
    return [{**leak, "ignored": EXAMPLE} if "ignored" not in leak and is_example(leak) else leak for leak in leaks]
