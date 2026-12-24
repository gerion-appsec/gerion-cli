"""What the dependency scanner cannot check is said: silence would look like "no vulnerabilities"."""
import json
import shutil
import subprocess

import pytest

from gerion_cli.tools import parse_sca_tool_output, run_sca_tool
from gerion_cli.tools.unchecked import is_version, report_unchecked, unread_manifests

PACKAGE = json.dumps({"dependencies": {"lodash": "^4.17.0"}})
MANIFESTS = {
    "package.json": (PACKAGE, "yarn.lock"),
    "pyproject.toml": ('[project]\ndependencies = ["django>=2.0"]\n', "uv.lock"),
    "Pipfile": ('[packages]\ndjango = "*"\n', "Pipfile.lock"),
    "Cargo.toml": ('[dependencies]\ntime = "0.1"\n', "Cargo.lock"),
    "composer.json": ('{"require": {"php": ">=8", "guzzlehttp/guzzle": "^6.0"}}', "composer.lock"),
    "Gemfile": ('gem "rack", "~> 2.0"\n', "Gemfile.lock"),
    "Package.swift": ('.package(name: "Vapor", url: "https://github.com/vapor/vapor.git", from: "4.0.0"),\n', "Package.resolved"),
    "pubspec.yaml": ("name: a\ndev_dependencies:\n  lints: ^4.0.0\n", "pubspec.lock"),
    "mix.exs": ('  defp deps do\n    [\n      {:plug, "~> 1.0"},\n    ]\n', "mix.lock"),
    "build.gradle": ("dependencies {\n  implementation 'org.a:b:1.0'\n}\n", "gradle.lockfile"),
    "build.gradle.kts": ("dependencies {\n  testImplementation(libs.junit.api)\n}\n", "gradle/verification-metadata.xml"),
}


def write(folder, files):
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)


def unread(folder):
    return [str(path).removeprefix(f"{folder}/") for path, _ in unread_manifests(str(folder))]


@pytest.mark.parametrize("name", MANIFESTS)
def test_a_manifest_needs_a_lockfile(tmp_path, name):
    text, lockfile = MANIFESTS[name]
    write(tmp_path, {name: text})
    assert unread(tmp_path) == [name]
    write(tmp_path, {lockfile: ""})
    assert unread(tmp_path) == []


@pytest.mark.parametrize(("name", "text"), [
    ("package.json", '{"name": "a"}'),
    ("package.json", '{"dependencies": {"b": "workspace:*", "c": "file:../c"}}'),
    ("package.json", "not json"),
    ("package.json", "[1]"),
    ("package.json", "[" * 100_000),
    ("pyproject.toml", "[tool.ruff]\nline-length = 1\n"),
    ("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.12"\nb = {path = "../b"}\n'),
    ("composer.json", '{"require": {"php": ">=8", "ext-json": "*"}}'),
    ("Package.swift", '.package(path: "../b"),\n'),
    ("pubspec.yaml", "dependencies:\n  flutter:\n    sdk: flutter\n  b:\n    path: ../b\nflutter:\n  uses: x\n"),
    ("mix.exs", '  {:b, path: "../b"},\n  {:c, in_umbrella: true}\n'),
    ("build.sbt", 'name := "a"\nscalaVersion := "3.3.1"\n'),
    ("Cargo.toml", '[dependencies]\nb = {path = "../b"}\n'),
    ("build.gradle", "dependencies {\n  implementation project(':core')\n}\n"),
])
def test_nothing_to_check(tmp_path, name, text):
    write(tmp_path, {name: text})
    assert unread(tmp_path) == []


def test_a_workspace_is_covered_by_the_lockfile_above(tmp_path):
    write(tmp_path, {"yarn.lock": "lodash@^4.17.0:\n", "packages/a/package.json": PACKAGE,
                     "examples/b/package.json": '{"dependencies": {"left-pad": "1"}}'})
    assert unread(tmp_path) == ["examples/b/package.json"]


def test_a_gradle_lockfile_is_of_its_project_only(tmp_path):
    write(tmp_path, {"gradle.lockfile": "", "app/build.gradle": MANIFESTS["build.gradle"][0]})
    assert unread(tmp_path) == ["app/build.gradle"]
    write(tmp_path, {"gradle/verification-metadata.xml": ""})
    assert unread(tmp_path) == []


def test_what_git_ignores_does_not_count(tmp_path):
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    write(tmp_path, {".gitignore": "yarn.lock\nbuild/\n", "yarn.lock": "", "package.json": PACKAGE,
                     "build/package.json": PACKAGE})
    assert unread(tmp_path) == ["package.json"]


def test_the_warnings(tmp_path, capsys):
    write(tmp_path, {f"{n}/package.json": PACKAGE for n in range(7)})
    source = {"path": str(tmp_path / "requirements.txt")}
    report_unchecked(str(tmp_path), [
        {"source": source, "packages": [{"package": {"name": "django", "version": ""}},
                                        {"package": {"name": "rack", "version": "1.0"}},
                                        {"package": {"name": "from-git", "version": "", "commit": "abc"}}]},
        *({"source": {"path": str(tmp_path / lockfile)}, "packages": [{"package": {"name": "itself", "version": ""}}]}
          for lockfile in ("uv.lock", "packages.lock.json")),
    ])
    output = "".join(capsys.readouterr())
    said = " ".join(output.split())
    assert "7 file(s) were not checked" in said and "0/package.json (needs package-lock.json)" in said
    assert "and 2 more" in said
    assert "1 dependency was not checked" in said and "requirements.txt (django)" in said
    assert "itself" not in said and "from-git" not in said


def test_a_manifest_that_the_scanner_cannot_read(tmp_path, capsys):
    write(tmp_path, {"build.sbt": 'libraryDependencies += "org.typelevel" %% "cats-core" % "2.10.0"\n'})
    report_unchecked(str(tmp_path), [])
    said = " ".join("".join(capsys.readouterr()).split())
    assert "1 file(s) were not checked, because the scanner cannot read them: build.sbt" in said
    assert "Commit the lockfile" not in said


def test_nothing_is_said_when_everything_is_checked(tmp_path, capsys):
    write(tmp_path, {"package.json": PACKAGE, "package-lock.json": ""})
    report_unchecked(str(tmp_path), [{"source": {"path": "package-lock.json"},
                                      "packages": [{"package": {"name": "lodash", "version": "4.17.21"}}]}])
    assert "".join(capsys.readouterr()) == ""


def test_the_runner_only_returns_the_vulnerable(monkeypatch, tmp_path):
    clean = {"package": {"name": "a", "version": "1"}}
    vulnerable = {"package": {"name": "b", "version": "1"}, "vulnerabilities": [{"id": "X"}]}
    results = [{"source": {"path": "one"}, "packages": [clean, vulnerable]}, {"source": {"path": "two"}, "packages": [clean]}]
    monkeypatch.setattr("gerion_cli.tools.sca._run_osv_scanner", lambda *args: results)
    assert run_sca_tool(str(tmp_path)) == [{"source": {"path": "one"}, "packages": [vulnerable]}]


@pytest.mark.parametrize(("version", "exact"), [
    ("1.0", True), ("v1.2.3-beta+4", True), ("1.0-SNAPSHOT", True), ("a387470ae5", True), ("1!2.0", True),
    ("LATEST", False), ("@MAVEN.DEPLOY.VERSION@", False), ("${version2}", False), ("[13.0.1,)", False), ("4.5.*", False),
    ("*", False), ("", False), (None, False),
])
def test_is_version(version, exact):
    assert is_version(version) is exact


def test_a_version_that_is_not_one_keeps_the_severity(mock_metadata):
    def finding(version):
        vulnerability = {"id": "GHSA-1", "database_specific": {"severity": "CRITICAL"}}
        package = {"package": {"name": "a", "version": version, "ecosystem": "Maven"}, "vulnerabilities": [vulnerability]}
        return parse_sca_tool_output([{"source": {"path": "pom.xml"}, "packages": [package]}], mock_metadata)[0]

    exact, unknown = finding("1.0"), finding("LATEST")
    assert exact["title"] == "a 1.0 — 1 vulnerability"
    assert unknown["title"] == "a LATEST — 1 possible vulnerability, version not checked"
    assert unknown["mitigation"].startswith("Check which version of a is installed")
    assert unknown["severity"] == exact["severity"] == "CRITICAL"
    assert unknown["ignored"] is None


@pytest.mark.skipif(not shutil.which("osv-scanner"), reason="osv-scanner is not installed")
def test_the_scanner_lists_what_it_cannot_check(tmp_path, capsys):
    write(tmp_path, {"requirements.txt": "django>=3.2,<4\n"})
    assert run_sca_tool(str(tmp_path)) == []
    assert "requirements.txt (django)" in " ".join("".join(capsys.readouterr()).split())
