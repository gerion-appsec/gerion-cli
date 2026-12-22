# Agent Rules — Gerion CLI

## MANDATORY: Session Start

1. Read `spec/project_context.md` BEFORE any work.
2. Persist these rules in your internal context for the entire session.

## User Preferences

- **Language**: Conversation in Spanish. Code/Comments/Docs in English.
- **Principles**: SOLID, DRY, KISS. Respect existing patterns.
- **Python Style**: PEP 8, type hints on public APIs, Python 3.12+.
- **Commits**: No "Co-Authored-By". Verbose messages explaining *why*, not *what*.

## Development Workflow

1. **Verify**: Run `uv run pytest` and `uv run ruff check .` yourself, and report what you did not run. A bug fix starts with a test that reproduces it.
2. **Git**: Work on a `feature/<name>` branch from `develop`, with several semantic commits and no attribution trailers, once the change is reviewed and its checks pass. Merge, push, tag and release only with the user's explicit approval. A push of this repository also publishes the SAST rules.
3. **Docs**: Update `README.md`, `CHANGELOG.md` and `spec/` in the same change that makes them outdated.

## Coding Rules

- **Logging**: Use Rich functions (`error()`, `warning()`, `success()`) — NOT `print()`.
- **Secrets**: Always use `SecretString` wrapper. Never log secret values.
- **Premium**: Discover optional plugins through the `gerion.enrichers` entry-point group. Core must work without any premium package; plugin failures warn and preserve scanner findings.
- **Error handling**: Scanner failures raise `ToolError`; empty findings mean a completed scan. API helpers return `None`/`False` for delivery/authentication failures. The command layer owns exit codes (`1 > 3 > 4`; `2` is invalid usage).
- **Tests**: pytest + mock scanner execution (`subprocess.Popen`) and `httpx` as appropriate. Fixtures in `tests/fixtures/`.
