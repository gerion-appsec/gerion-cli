"""The configuration shipped with the CLI, with the real Gitleaks."""
import shutil

import pytest

from gerion_cli.tools.secrets import run_secrets_tool

pytestmark = pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not installed")
PASSWORD = "hG7f" + "K2pQ9x"


def scan(tmp_path, *lines, config=None):
    (tmp_path / "settings.env").write_text("\n".join(lines))
    if config:
        (tmp_path / ".gitleaks.toml").write_text(config)
    return {leak["StartLine"]: leak.get("ignored") for leak in run_secrets_tool(str(tmp_path))}


@pytest.mark.parametrize(("url", "expected"), [
    (f"postgres://app:{PASSWORD}@db.acme.io:5432/app", {1: None}),
    (f"mongodb+srv://app:{PASSWORD}@cluster0.mongodb.net/app", {1: None}),
    (f"redis://:{PASSWORD}@10.0.0.5:6379", {1: None}),
    (f"postgres://app:{PASSWORD}@[2001:4860::1]:5432/app", {1: None}),
    ("postgres://app:password@db.acme.io/app", {1: None}),  # people use it
    (f"postgres://app:{PASSWORD}@db:5432/app", {1: "review"}),
    (f"postgres://app:{PASSWORD}@localhost:5432/app", {}),
    (f"postgres://app:{PASSWORD}@[::1]:5432/app", {}),
    (f"postgres://app:{PASSWORD}@db.example.com/app", {}),
    (f"postgres://app:{PASSWORD}@[2001:db8::1]:5432/app", {}),
    ("postgres://app:${DB_PASSWORD}@db.acme.io/app", {}),
    (f"postgres://app:{PASSWORD}@{{host}}:5432/app", {}),
    ("postgres://user:password@host:port/app", {}),
    ("postgres://user:password@host[:port]/app", {}),
    ("postgres://user:password@[host]:5432/app", {}),
])
def test_a_connection_is_judged_by_where_it_goes(tmp_path, url, expected):
    assert scan(tmp_path, f"DATABASE_URL={url}") == expected


def test_the_rules_that_are_wrong_too_often_are_off(tmp_path):
    assert scan(tmp_path, 'sourcegraph = "' + "1f0c5b9a" * 5 + '"', 'api_key = "a8Fk29dLxQ0pZr7TnV3b"') == {}


def test_a_token_of_sourcegraph_has_its_prefix(tmp_path):
    commit = "1f0c5b9a" * 5
    assert scan(tmp_path, f"A=sgp_{commit}", f"B=sgp_local_{commit}", f"sourcegraph={commit}") == {1: None, 2: None}


@pytest.mark.parametrize("config", [
    "[extend]\nuseDefault = true\n",
    'title = "own"\n[[rules]]\nid = "own"\ndescription = "own"\nregex = "ACME-[0-9]{4}"\n',
])
def test_the_configuration_of_the_repository_applies_too(tmp_path, config):
    lines = [f"A=postgres://app:{PASSWORD}@db.acme.io/app", "B=ACME-1234"]
    found = scan(tmp_path, *lines, config=config)
    assert found[1] is None
    assert (2 in found) == ("ACME" in config)


def test_what_the_repository_hides_is_marked(tmp_path):
    config = "[extend]\nuseDefault = true\n[allowlist]\npaths = ['settings']\n"
    assert scan(tmp_path, f"A=postgres://app:{PASSWORD}@db.acme.io/app", config=config) == {1: "suppressed"}
