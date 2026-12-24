"""
What the scanned repository hides from the scanners, with comments or with their ignore files.

It is reported with `ignored: suppressed` instead of being left out: the platform takes as fixed
whatever stops coming, so a line in a file of the repository would look like a repair.
"""
import os
from collections.abc import Callable, Collection, Hashable, Iterator
from typing import Any

from gerion_cli.core import get_scan_root, warning
from gerion_cli.tools._runner import ToolError

SUPPRESSED = "suppressed"
EXAMPLE = "example"
REVIEW = "review"
INFORMATIVE = "informative"
_NOT_WALKED = {".git", "node_modules"}

Items = list[dict[str, Any]]


def repository_files(code_path: str) -> Iterator[str]:
    """The files under the scanned path, which can be a file itself."""
    if os.path.isfile(code_path):
        yield code_path
    for directory, directories, files in os.walk(code_path):
        directories[:] = [name for name in directories if name not in _NOT_WALKED]
        for name in files:
            yield os.path.join(directory, name)


def has_file(code_path: str, name: str) -> bool:
    """Whether a file with this name is in the scanned path or above it, inside its repository."""
    if any(os.path.basename(path) == name for path in repository_files(code_path)):
        return True
    root, directory = get_scan_root(code_path), os.path.realpath(code_path)
    while directory != root and directory != os.path.dirname(directory):
        directory = os.path.dirname(directory)
        if os.path.exists(os.path.join(directory, name)):
            return True
    return False


def add_suppressed(tool: str, visible: Items, scan_all: Callable[[], Items], key: Callable[[dict[str, Any]], Hashable]) -> Items:
    """
    `visible` and then, marked, what only appears in `scan_all`, a scan that does not obey the repository.

    If that scan fails, `visible` is still good: somebody may ignore a folder because the scanner cannot take it.
    """
    try:
        everything = scan_all()
    except ToolError as e:
        warning(f"What the repository hides from {tool} could not be checked: {e}")
        return visible
    known: Collection[Hashable] = {key(item) for item in visible}
    return visible + [{**item, "ignored": SUPPRESSED} for item in everything if key(item) not in known]
