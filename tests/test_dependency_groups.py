"""Which dependencies are only used to develop, as OSV-Scanner reads it in each manifest."""
import pytest

from gerion_cli.tools.parser import parse_sca_tool_output

METADATA = dict.fromkeys(["repository_name", "branch_name", "build_id", "commit_hash", "commit_author"], "x") | {"code_path": ""}


def groups(manifest, *packages):
    wrappers = [{"package": {"name": name, "version": "1", "ecosystem": "npm"}, "vulnerabilities": [{"id": f"V-{name}"}]}
                | ({"dependency_groups": found} if found else {}) for name, found in packages]
    findings = parse_sca_tool_output([{"source": {"path": str(manifest)}, "packages": wrappers}], METADATA)
    return {finding["component_name"]: finding["dependency_groups"] for finding in findings}


@pytest.mark.parametrize("manifest", ["package-lock.json", "composer.lock", "Pipfile.lock", "pom.xml"])
def test_without_groups_it_is_of_production_where_the_manifest_tells(manifest):
    assert groups(f"/app/{manifest}", ("a", None), ("b", ["dev"])) == {"a": [], "b": ["dev"]}


@pytest.mark.parametrize("manifest", ["uv.lock", "requirements.txt", "yarn.lock", "go.mod", "pnpm-lock.yaml"])
def test_elsewhere_it_is_not_known(manifest):
    assert groups(f"/app/{manifest}", ("a", None), ("b", ["dev"])) == {"a": None, "b": ["dev"]}


@pytest.mark.parametrize("line, expected", [('groups = ["main"]', []), ('category = "dev"', None), ("", None)])
def test_poetry_tells_since_2_0(tmp_path, line, expected):
    lock = tmp_path / "poetry.lock"
    lock.write_text(f'[[package]]\nname = "a"\n{line}\n')
    assert groups(lock, ("a", None)) == {"a": expected}
    lock.unlink()
    assert groups(lock, ("a", None)) == {"a": None}


def test_a_package_that_is_there_twice():
    assert groups("package-lock.json", ("a", ["dev"]), ("a", None)) == {"a": []}
    assert groups("package-lock.json", ("a", None), ("a", ["dev"])) == {"a": []}
    assert groups("package-lock.json", ("a", ["dev"]), ("a", ["optional"])) == {"a": ["dev", "optional"]}
