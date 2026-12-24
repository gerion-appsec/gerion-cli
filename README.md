# Gerion CLI

A unified command-line interface for running security scans on codebases. Gerion CLI orchestrates multiple open-source scanning tools, normalizes their output into a consistent finding model, and optionally forwards results to the Gerion API Gateway for centralized management.

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](Dockerfile)

---

## Scan types

| Type | Tool | Version | Detects |
|------|------|---------|---------|
| SAST | [Opengrep](https://github.com/opengrep/opengrep) | 2.2.0 | Code vulnerabilities and anti-patterns |
| SCA | [OSV-Scanner](https://github.com/google/osv-scanner) | 2.7.1 | Vulnerable dependencies (CVEs) |
| IaC | [KICS](https://github.com/Checkmarx/kics) | 2.2.3 | Infrastructure as Code misconfigurations |
| Secrets | [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Hardcoded secrets and credentials |
| CBOM | [gerion-cbom](https://github.com/gerion-appsec/gerion-cbom) | 0.9.0 | The cryptography that the code uses, and which of it is weak or quantum-vulnerable |

The first four produce findings. CBOM produces an [inventory](#cryptographic-inventory).

---

## Requirements

- Python 3.12+
- [uv](https://docs.astral.sh/uv/)
- `git` in `PATH` to read repository metadata (repository, branch, commit, author); without it scans still run with default metadata
- Linux or macOS, x86_64 or arm64 (scanner binaries are downloaded for your platform and verified against pinned SHA-256 checksums)
- [Go](https://go.dev/doc/install) 1.26.2+ to build KICS from source (it publishes no prebuilt binaries)

---

## Installation

### With Make (recommended)

```sh
git clone https://github.com/gerion-appsec/gerion-cli.git
cd gerion-cli
make install
```

`make install` installs Python dependencies via uv and downloads all scanner binaries to `$HOME/.local/bin/`. Make sure that directory is in your `PATH`.

Individual targets are also available:

```sh
make install-python       # uv sync only
make gitleaks             # Install Gitleaks only
make opengrep             # Install Opengrep only
make osv-scanner          # Install OSV-Scanner only
make kics                 # Install KICS only
make gerion-cbom         # Install gerion-cbom only

make uninstall            # Uninstall everything
make check                # Verify all tools are available in PATH
make test                 # Run the test suite (pytest)
make lint                 # Run ruff
make clean                # Uninstall everything and remove the virtual environment (`.venv`)
```

### With Docker

The Docker image bundles all scanner binaries and the CLI in a single image (linux/amd64 and linux/arm64). No local installation required. The CLI is installed as a regular Python package, and every downloaded scanner binary is verified against a pinned SHA-256 at build time.

```sh
docker build -t gerion-cli .
docker run --rm gerion-cli --help
```

---

## Configuration

Credentials and API endpoint are read from environment variables:

```sh
export GERION_API_URL="https://api.gerion.dev"
export GERION_API_KEY="your-m2m-api-key"
```

Use an `https://` API URL: the API key is sent to it. Plain `http://` is accepted for local development but prints a warning unless the host is `localhost`, `127.0.0.1` or `::1`. To trust a private CA, set `GERION_CA_BUNDLE` to a PEM file or to a directory of hashed certificates.

Use `env.example` as a template and export its variables in your shell or CI environment; the CLI does not load `.env` files automatically. Command options can also be passed as CLI flags.

The `CLIENT_ID` is set automatically to `gerion-cli-{version}` (e.g. `gerion-cli-1.1.1`). It can be overridden with `GERION_CLIENT_ID` if needed.

---

## Usage

### Running a scan

```sh
# With uv
uv run gerion sast-scan [CODE_PATH] [OPTIONS]

# With Docker
docker run --rm -v "$PWD:/code" gerion-cli sast-scan /code
```

Each scan command accepts the same core set of options:

| Option | Env var | Description |
|--------|---------|-------------|
| `--api-url` | `GERION_API_URL` | Gerion API Gateway base URL |
| `--api-key` | `GERION_API_KEY` | M2M API key for authentication |
| `--client-id` | `GERION_CLIENT_ID` | Client identifier (default: `gerion-cli-{version}`) |
| `--output-file` | — | Write results to a file (suppresses API and console output) |
| `--format` | — | Output format for stdout: `json`, `markdown`, `sarif`, `table` |
| `--timeout` | — | Scanner execution timeout in seconds (default: 180) |
| `--fail-on` | `GERION_FAIL_ON` | Exit with code 3 if any finding has at least this severity: `critical`, `high`, `medium`, `low` (default: unset, findings never fail the command) |
| `--sast-rules` | `GERION_SAST_RULES` | SAST and `scan-all` only. Opengrep rules: `gerion` (default, bundled), `registry` (Semgrep Registry, see below) or a path to a rules file or directory |
| `--log-level` | — | Logging verbosity: `debug`, `info`, `warning`, `error`, `critical` |

The IaC scan additionally accepts `--queries-path` to specify a custom KICS queries directory.

### Code that SAST leaves out

Opengrep does not scan `test/`, `tests/`, `node_modules/`, `vendor/`, `build/`, `dist/`, `.venv/`, `.tox/`
or `*.min.js`, nor what git ignores. A `.semgrepignore` file in the project, with the syntax of
`.gitignore`, **replaces** that list. The other scanners do scan the tests.

### SAST rules

By default Opengrep runs with the rules bundled in the CLI (`gerion_cli/sast_rules/`, a
gerion-rules release): Gerion's own rules plus rules
imported from GitLab, OpenCTEM, elttam, 0xdea and CodeVigilant, all under MIT or Apache-2.0
(attribution in `gerion_cli/sast_rules/NOTICE`). They need no network access. The log names
the version in use (`SAST rules: gerion-rules 0.6.0 (489 rules, bundled)`).

They cover Python, Java, JavaScript, TypeScript, Go, C#, PHP (mainly WordPress), Scala, C and C++.
If the project has code in a language without rules, such as Kotlin or Ruby, the scan warns
that it was not analysed.

`--sast-rules registry` uses the Semgrep Registry instead (`opengrep --config auto`), as the CLI
did up to 1.1.x. Those rules are licensed under the Semgrep Rules License v1.0, which allows use
only for your own internal business purposes and not as part of a service offered to others;
the CLI prints that notice on every run. They are downloaded at scan time, so the scan fails
without internet access.

`--sast-rules <path>` runs your own rules file or directory.

To update the bundled rules, run `scripts/update-sast-rules.sh gerion-rules-<version>.tar.gz`
with the release tarball and its `.sha256` next to it.

Rules may use the legacy severities (`ERROR`, `WARNING`, `INFO`) or `CRITICAL`, `HIGH`,
`MEDIUM`, `LOW`; both map to the same four Gerion severities.

### Cryptographic inventory

```sh
uv run gerion cbom-scan [CODE_PATH] [OPTIONS]
```

`cbom-scan` finds the algorithms, keys, certificates and protocols of Java, Kotlin and Python code, and judges each one with NIST IR 8547: `weak` (broken today), `quantum-vulnerable` (with the year by which to migrate it), `unknown`, `quantum-safe` or `na`. It is an inventory, not a list of findings: it has no severities, no `--fail-on` and no `--format`, and what it finds never changes the exit code.

- Without API credentials it prints a table. `--output-file` saves the [CycloneDX](https://cyclonedx.org/) document instead.
- The upload does not include the fragments of source code that the document can quote (`additionalContext`). The file saved with `--output-file` does.
- The upload does include file paths, the names of keys and functions, and the subject and issuer of certificates, which can name people. To leave the inventory out of `scan-all`, use `--no-cbom` or set `GERION_CBOM=false`.
- With no Java, Kotlin or Python code, or if some files could not be read, it prints a warning: an empty inventory does not mean that there is no cryptography.
- The platform must accept CBOMs. An older one answers 404, and the command exits with code 4.

`gerion-cbom` is a separate program under AGPL-3.0. `make install` puts it in its own environment, `$HOME/.local/share/gerion-cbom`.

### SCA

The SCA scan uses OSV-Scanner with the `--no-resolve` flag. This disables dynamic/estimated dependency resolution for open manifests (like `requirements.txt`) to prevent false positives caused by resolving to the minimum compatible versions of transitive dependencies. For projects utilizing lockfiles (such as `poetry.lock`, `package-lock.json`, etc.), transitive dependencies are still fully analyzed since they are already explicitly declared in the lockfile.

What cannot be checked is said in a warning; it does not change the exit code:

- **A manifest without its lockfile.** `package.json`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `Gemfile`, `composer.json` and `build.gradle` only have ranges, so the scanner does not read them. Commit the lockfile. One that git ignores is not read either.
- **A dependency without an exact version**, such as `django` or `django>=3.2,<4` in `requirements.txt`, or one of a `pom.xml` that takes its version from a parent.

With only a minimum, such as `django>=2.0`, the version checked is the minimum. If the version is not one (`LATEST`, `[13.0.1,)`), the findings say "version not checked" and keep their severity.

### What does not count

Some findings are marked with `ignored` in the JSON output and sent to the platform, but they are not in the table, Markdown or
SARIF, and `--fail-on` leaves them out:

| `ignored` | Reason |
|---|---|
| `suppressed` | The repository hides it, with a comment (`gitleaks:allow`, `nosem`, `kics-scan ignore`) or an ignore file |
| `review` | A rule made for a manual review, with a severity below high |
| `informative` | KICS reports it only as information |
| `example` | The header of a private key without a key |

Secrets are found by the known format of each provider. A password has none, so only that of a connection string is found, such
as `postgres://user:password@db.acme.io`. It counts when it goes to a full name or an address, is for `review` when it goes to a
name without a domain, such as `db`, and is left out when it goes to `localhost` or to a name reserved for examples.

The settings of Gitleaks and KICS are in `gerion_cli/scanner_config/`, which is part of the package and of the image.
A `.gitleaks.toml` in the repository applies on top of them.

### Finding ids

The platform follows a finding from one scan to the next by its `finding_id`, and a dismissal
applies to that id. File paths are relative to the root of the repository, so the directory the scan
runs from does not matter. Outside a repository they are relative to the scanned directory.

| Scan | The id is made of | It changes when |
|---|---|---|
| SAST | File, rule, matched code without spaces, and its order if the same code repeats in the file | The matched code is edited or the file is renamed |
| IaC | File, query, place in the document, and its order if it repeats | The element is renamed |
| Secrets | File, rule and matched text | The secret changes: a dismissal never covers another secret |
| SCA | File, package and version | The package is upgraded: a dismissal never covers another version |

`previous_finding_id` is the id that version 1.2 gave to the same finding, or `null` if it did not
change. The platform uses it to rename what it already stored.

### Output routing

When a scan completes, output is dispatched according to this priority:

1. `--output-file` — writes to file; format inferred from extension or set with `--format`
2. `--format` — prints to stdout in the chosen format
3. API credentials present — sends results to the Gerion API Gateway
4. Fallback — displays a findings table in the console

### Scan all

Runs the four scan types and the cryptographic inventory, and aggregates the results:

```sh
uv run gerion scan-all [CODE_PATH] [OPTIONS]
```

The scanners run in parallel; their results are always parsed and reported in the same order (Secrets, SCA, IaC, SAST, CBOM). If `gerion-cbom` is not installed, the CBOM is skipped with a warning and the exit code does not change; `--no-cbom` leaves it out. In the aggregated output, the CBOM is only part of JSON, under `cbom` (`inventory`, in Gerion's model, and `document`). Each scan keeps its own `scan_duration`, while the summary and the aggregated metadata's `scan_duration` report the wall-clock time of the whole command. On small CI runners, `--sequential` runs the scanners one after another for a lower peak CPU and memory use. `--timeout` applies to each scanner.

When `--output-file` or `--format` is set, individual scan outputs are suppressed and the combined results are handled at the end. The output format is inferred from the file extension exactly as for single scans.

Every scan runs even if another one fails. The results of the scans that succeeded are still emitted, the summary lists the failed scans, and the command exits with code 1.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | The scan completed and, if `--fail-on` is set, no finding reached the threshold. |
| `1` | A scanner could not run or failed (binary not in `PATH`, timeout, unexpected scanner exit code, missing or invalid report), or an unexpected command/output error prevented completion. |
| `2` | Invalid command-line usage (Typer/Click validation). |
| `3` | `--fail-on` is set and at least one finding has that severity or higher. Results are output or uploaded as usual first. |
| `4` | Authentication or delivery to the API failed; the scan results were not stored. |

For scan commands, precedence is `1 > 3 > 4`. All detected problems are reported even when a higher-priority code wins. `scan-all` evaluates `--fail-on` across all completed scans. Findings with an unknown or missing severity count as `low`. Without API credentials the CLI runs in console mode, which is not a failure; with credentials, a failed upload still prints the findings table but exits `4` unless a higher-priority condition applies.

A project with nothing to scan (for example no dependency manifests for SCA) is a completed scan with no findings, not an error.

### Report

Says what to do in a branch, with what the platform has stored:

```sh
uv run gerion report [PATH] [OPTIONS]
```

| Option | Short | Description |
|--------|-------|-------------|
| `--repo` | `-r` | Override repository name filter |
| `--branch` | `-b` | Override branch name filter |
| `--type` | `-t` | Filter by scan type: `SAST`, `SCA`, `IaC`, `SECRETS` |
| `--severity` | `-s` | Describe the tasks from this severity up: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. With `--view findings`, only that severity |
| `--format` | `-f` | Report format: `text`, `json`, `markdown`, `pdf` (default: `text`) |
| `--view` | — | `tasks` or `findings` (default: `tasks`, and `findings` with `--format json`) |
| `--output-file` | `-o` | Write report to file |
| `--active-only` / `--all` | — | Include only active findings (default: `--active-only`) |
| `--include-description` / `--no-description` | — | Include finding descriptions (default: on) |
| `--include-mitigation` / `--no-mitigation` | — | Include remediation guidance (default: on) |
| `--api-url` | `-u` | Gerion API Gateway base URL |
| `--api-key` | `-k` | M2M API key, with the permission `read:findings` |

A **task** is a set of findings that are fixed at once: an upgrade that closes several vulnerabilities, or one rule in
several files. Each one has the reason, the fix, every place and how much of it is already fixed. The report also gives
the score, what does not count and the last scans.

- `--view tasks --format json` gives the tasks with the ids of their findings, for a script or an AI agent.
- It needs a platform with `/api/v1/reporting/tasks` (Data API and gateway 2.5.0). An older one gives the findings, with a warning.

---

## CI/CD integration

### GitHub Actions

```yaml
- name: Gerion security scan
  env:
    GERION_API_URL: ${{ secrets.GERION_API_URL }}
    GERION_API_KEY: ${{ secrets.GERION_API_KEY }}
  run: |
    docker run --rm -v "$PWD:/code" \
      -e GERION_API_URL -e GERION_API_KEY \
      gerion-cli scan-all /code --fail-on high   # exit 3 on HIGH or CRITICAL findings
```

### GitLab CI

```yaml
gerion-scan:
  image: gerion-cli:latest
  script:
    # GERION_API_URL and GERION_API_KEY are read from the CI/CD variables
    - gerion scan-all . --fail-on high
```

Prefer passing the API key through the `GERION_API_KEY` environment variable rather than `--api-key`: command-line arguments are visible to other processes on the machine.

### Scan metadata

Scan results include Git metadata (repository, branch, commit hash, author, build ID, code path). It starts from the local Git repository, is overridden by the CI platform's variables (only when they are set and non-empty), and finally by the `GERION_*` variables.

| Platform | Variables read |
|----------|----------------|
| GitHub Actions (detected by `GITHUB_SERVER_URL`) | `GITHUB_REPOSITORY`, `GITHUB_HEAD_REF` / `GITHUB_REF_NAME`, `GITHUB_RUN_ID` (falls back to `GITHUB_RUN_ATTEMPT`), `GITHUB_WORKSPACE`, `GITHUB_ACTOR`. Commit: PR head SHA from `GITHUB_EVENT_PATH` on `pull_request*` events (`GITHUB_EVENT_NAME`), else `GITHUB_SHA`, else `GITHUB_WORKFLOW_SHA` |
| GitLab CI | `CI_PROJECT_NAME`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME` / `CI_COMMIT_REF_NAME`, `CI_PIPELINE_ID` (falls back to `CI_JOB_ID`, then `CI_CONCURRENT_ID`), `CI_PROJECT_DIR` (falls back to `CI_BUILDS_DIR`), `CI_COMMIT_SHA`, `CI_COMMIT_AUTHOR` |
| Jenkins | `GIT_URL`, `GIT_BRANCH`, `BUILD_NUMBER`, `WORKSPACE`, `GIT_COMMIT`, `GIT_COMMITTER_NAME` |
| Manual overrides | `GERION_REPO_NAME`, `GERION_BRANCH_NAME`, `GERION_COMMIT_HASH`, `GERION_BUILD_ID` |

The API expects `build_id` to be numeric: CI detection only uses numeric values and otherwise keeps `0`, and a non-numeric `GERION_BUILD_ID` prints a warning. Scans are stored per (organization, branch, scan type, build ID), so a build ID that is unique per run keeps one scan per run.

The updated official GitHub Action forwards `GITHUB_RUN_ID`, `GITHUB_ACTIONS`, `GITHUB_EVENT_NAME` and the other metadata variables, and mounts `GITHUB_EVENT_PATH` read-only when available. This preserves per-run history and lets the CLI record PR head commits. Use an Action revision containing this update; older revisions fall back to `GITHUB_RUN_ATTEMPT` and `GITHUB_SHA`.


---

## Contributing

1. Fork this repository.
2. Create a branch for your change.
3. Commit your changes with a descriptive message.
4. Open a pull request.

---

## Versioning

This repository follows [Semantic Versioning 2.0.0](https://semver.org/) and is versioned independently of the other Gerion components.

- **Public contract**: command names, options, exit codes and output formats, as documented in this README and in `CHANGELOG.md`.
- **MAJOR**: a change that breaks that contract (removing or renaming a command or option, changing the meaning of an exit code or the structure of an output format).
- **MINOR**: backwards-compatible additions (new commands, options, scan types or output fields).
- **PATCH**: backwards-compatible fixes, dependency updates and internal changes.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/): `fix:` maps to a patch, `feat:` to a minor, and a `!` after the type or a `BREAKING CHANGE:` footer to a major.

The version lives in `pyproject.toml`; `gerion --version` reads it from the installed package. Releases are tagged `vX.Y.Z` with annotated tags on `main`. Versions up to 1.1.1 predate this policy and were not bumped by contract; tags are never moved or reused.

## License

Apache 2.0 — see [LICENSE](LICENSE).

---

## Links

- [Issues](https://github.com/gerion-appsec/gerion-cli/issues)
- [gerion.dev](https://gerion.dev)
