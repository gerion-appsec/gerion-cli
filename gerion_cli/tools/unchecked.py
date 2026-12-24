"""
What the dependency scanner leaves out without saying it: manifests it does not read, because only
their lockfile has versions, and dependencies whose version it cannot tell.
"""
import json
import os
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

from gerion_cli.core import get_scan_root, warning
from gerion_cli.core.metadata import list_repository_files
from gerion_cli.tools.suppressions import repository_files

_SHOWN = 5
# Placeholders (`@VERSION@`, `${version}`), keywords (`LATEST`) and ranges (`[1.0,)`, `4.5.*`)
_NOT_A_VERSION = re.compile(r"[\[\](),*@${}<>=\s]|^\D*$")


def is_version(version: str | None) -> bool:
    return bool(version) and not _NOT_A_VERSION.search(version)


def _is_local(requirement: Any) -> bool:
    """A dependency that is another folder of the repository."""
    if isinstance(requirement, dict):
        return "path" in requirement
    return isinstance(requirement, str) and requirement.startswith(("workspace:", "file:", "link:", "portal:"))


def _external(*tables: Any) -> set[str]:
    return {
        name for table in tables if isinstance(table, dict)
        for name, requirement in table.items() if not _is_local(requirement)
    }


def _package_json(text: str) -> set[str]:
    data = json.loads(text)
    return _external(*(data.get(key) for key in ("dependencies", "devDependencies", "optionalDependencies")))


def _composer_json(text: str) -> set[str]:
    data = json.loads(text)
    # The others are the platform: php, ext-json...
    return {name for name in _external(data.get("require"), data.get("require-dev")) if "/" in name}


def _pyproject(text: str) -> set[str]:
    data = tomllib.loads(text)
    project, poetry = data.get("project", {}), data.get("tool", {}).get("poetry", {})
    lists = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values(),
             *data.get("dependency-groups", {}).values()]
    names = {re.split(r"[^\w.-]", item.strip(), maxsplit=1)[0] for items in lists for item in items if isinstance(item, str)}
    groups = [group.get("dependencies") for group in poetry.get("group", {}).values()]
    return names | _external(poetry.get("dependencies"), poetry.get("dev-dependencies"), *groups) - {"python"}


def _pipfile(text: str) -> set[str]:
    data = tomllib.loads(text)
    return _external(data.get("packages"), data.get("dev-packages"))


def _cargo_toml(text: str) -> set[str]:
    data = tomllib.loads(text)
    places = [data, data.get("workspace", {}), *data.get("target", {}).values()]
    return _external(*(place.get(key) for place in places
                       for key in ("dependencies", "dev-dependencies", "build-dependencies")))


def _matches(pattern: str) -> Callable[[str], set[str]]:
    expression = re.compile(pattern, re.MULTILINE)
    return lambda text: set(expression.findall(text))


class _Manifest(NamedTuple):
    dependencies: Callable[[str], set[str]]
    lockfiles: tuple[str, ...]  # The first one is the one to suggest. None: the scanner cannot read this kind


# An entry of `dependencies:` or `dev_dependencies:`, with the lines that are deeper than it
_PUBSPEC_SECTION = re.compile(r"^(?:dev_)?dependencies:[ \t]*(?:#.*)?\n((?:[ \t]+.*\n|[ \t]*(?:#.*)?\n)*)", re.MULTILINE)
_PUBSPEC_ENTRY = re.compile(r"^(?P<indent>[ \t]+)(?P<name>\w+):(?P<value>.*\n(?:(?P=indent)[ \t]+.*\n)*)", re.MULTILINE)


def _pubspec(text: str) -> set[str]:
    # `sdk: flutter` is part of the platform
    return {
        entry["name"] for section in _PUBSPEC_SECTION.findall(text.replace("\r\n", "\n") + "\n")
        for entry in _PUBSPEC_ENTRY.finditer(section) if not re.search(r"\b(?:path|sdk):", entry["value"])
    }


_GRADLE = _Manifest(
    _matches(r"""^[ \t]*\w*(?:[iI]mplementation|[aA]pi|[cC]ompile|[cC]ompileOnly|[rR]untimeOnly|kapt|ksp)\b[ \t(]+"""
             r"""(?:platform\()?(["'][^"':\s]+:[^"':\s]+|libs\.[\w.]+)"""),
    ("gradle.lockfile", "buildscript-gradle.lockfile", "gradle/verification-metadata.xml"),
)
_MANIFESTS = {
    "package.json": _Manifest(
        _package_json, ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")),
    "pyproject.toml": _Manifest(_pyproject, ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml")),
    "Pipfile": _Manifest(_pipfile, ("Pipfile.lock",)),
    "Cargo.toml": _Manifest(_cargo_toml, ("Cargo.lock",)),
    "composer.json": _Manifest(_composer_json, ("composer.lock",)),
    "Gemfile": _Manifest(_matches(r"""^[ \t]*gem[ \t(]+["']([^"']+)"""), ("Gemfile.lock",)),
    "gems.rb": _Manifest(_matches(r"""^[ \t]*gem[ \t(]+["']([^"']+)"""), ("gems.locked",)),
    "Package.swift": _Manifest(_matches(r"""\.package\([^)]*?\burl:\s*["']([^"']+)"""), ("Package.resolved",)),
    "pubspec.yaml": _Manifest(_pubspec, ("pubspec.lock",)),
    "mix.exs": _Manifest(_matches(r"""^[ \t]*\{:(\w+),\s*["'\[]?(?!.*\b(?:path|in_umbrella):)"""), ("mix.lock",)),
    "build.sbt": _Manifest(_matches(r"""["']([\w.-]+["']\s*%{1,3}\s*["'][\w.-]+)["']\s*%"""), ()),
    "build.gradle": _GRADLE,
    "build.gradle.kts": _GRADLE,
}
_LOCKFILES = {os.path.basename(lockfile) for manifest in _MANIFESTS.values() for lockfile in manifest.lockfiles}
_LOCKFILES.add("packages.lock.json")  # NuGet: it is also optional, as the scanner reads the .csproj


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _normalized(text: str) -> str:
    return text.lower().replace("_", "-")


def _is_locked(path: str, manifest: _Manifest, dependencies: set[str], files: set[str]) -> bool:
    """
    Whether a lockfile covers the manifest: one next to it or, in a workspace, one above that
    names all its dependencies. In Gradle only the verification metadata is of all the projects.
    """
    own = directory = os.path.dirname(path)
    while True:
        for name in manifest.lockfiles:
            lockfile = os.path.join(directory, name)
            if lockfile not in files:
                continue
            if directory == own:
                return True
            if manifest is _GRADLE:
                if name.endswith(".xml"):
                    return True
                continue
            text = _normalized(_read(lockfile))
            if all(_normalized(dependency) in text for dependency in dependencies):
                return True
        if directory == os.path.dirname(directory):
            return False
        directory = os.path.dirname(directory)


def unread_manifests(code_path: str) -> Iterator[tuple[str, str | None]]:
    """(manifest, lockfile that it needs, if any helps) of the manifests with dependencies that nothing covers."""
    # As the scanner, which does not read what git ignores: a lockfile there does not count
    listed = list_repository_files(code_path)
    files = {os.path.realpath(path) for path in (repository_files(code_path) if listed is None else listed)}
    for path in sorted(files):
        manifest = _MANIFESTS.get(os.path.basename(path))
        if not manifest or "node_modules" in Path(path).parts:
            continue
        try:
            dependencies = manifest.dependencies(_read(path))
            if dependencies and not _is_locked(path, manifest, dependencies, files):
                yield path, manifest.lockfiles[0] if manifest.lockfiles else None
        except (OSError, ValueError, AttributeError, TypeError, RecursionError):
            continue  # Not a manifest, but a file with its name


def _without_version(results: Iterable[dict[str, Any]]) -> dict[str, list[str]]:
    """The dependencies of each manifest that were not looked up, because it does not say their version."""
    found: dict[str, list[str]] = {}
    for result in results:
        path = result.get("source", {}).get("path", "")
        if os.path.basename(path) in _LOCKFILES:
            continue  # There, what has no version is a project of the repository
        for wrapper in result.get("packages") or []:
            package = wrapper.get("package", {})
            if not package.get("version") and not package.get("commit"):
                found.setdefault(path, []).append(package.get("name", "unknown"))
    return found


def _some(items: list[str]) -> str:
    more = f" and {len(items) - _SHOWN} more" if len(items) > _SHOWN else ""
    return ", ".join(items[:_SHOWN]) + more


def report_unchecked(code_path: str, results: Iterable[dict[str, Any]]) -> None:
    """Say which dependencies were not checked. `results` has to include the packages without vulnerabilities."""
    root = get_scan_root(code_path)

    def shown(path: str) -> str:
        return os.path.relpath(os.path.realpath(path), root)

    unread = list(unread_manifests(code_path))
    manifests = [f"{shown(path)} (needs {lockfile})" for path, lockfile in unread if lockfile]
    unsupported = [shown(path) for path, lockfile in unread if not lockfile]
    if unsupported:
        warning(f"The dependencies of {len(unsupported)} file(s) were not checked, because the scanner cannot read "
                f"them: {_some(unsupported)}.")
    if manifests:
        warning(f"The dependencies of {len(manifests)} file(s) were not checked, because their lockfile is not in the "
                f"repository: {_some(manifests)}. Commit the lockfile to check them.")
    unversioned = _without_version(results)
    if unversioned:
        total = sum(len(names) for names in unversioned.values())
        files = [f"{shown(path)} ({_some(sorted(names))})" for path, names in unversioned.items()]
        warning(f"{total} {'dependency was' if total == 1 else 'dependencies were'} not checked, because the file does "
                f"not say an exact version: {_some(files)}.")
