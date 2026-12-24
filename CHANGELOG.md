# Changelog

## 2.4.0 — 2026-12-24

- **The password of a connection string is found again**, such as `postgres://user:password@db.acme.io`: databases, Redis and
  AMQP. It was lost with the generic rule in 2.3.0. It is judged by where it connects, not by how the password looks: with a
  name without a domain, such as `db`, it is for a manual review, and with `localhost`, a name reserved for examples or a
  template it is not reported.
- What Gerion changes in Gitleaks and KICS is now in configuration files of the package and the image
  (`gerion_cli/scanner_config/`), not in the code. A `.gitleaks.toml` of the repository still applies.

## 2.3.0 — 2026-12-24

- **`gerion report` says what to do.** It lists tasks, the findings that are fixed at once, instead of one row for each
  finding: the reason, the fix, every place, what is already fixed, the score, what does not count and the last scans.
  It needs a platform with `/reporting/tasks`; with an older one it warns and gives the findings, as before.
  `--view findings` gives them always. **The JSON report is still the list of findings**: use `--view tasks` for the
  tasks, with the ids of their findings.
- The report also says when the platform has no scans of that branch, which looked like a clean one, and a clean branch
  gets its file too. `--severity` describes from that severity up, as its help said. The progress messages no longer go
  to the standard output, so `gerion report -f json > file` is only JSON.
- **What the repository hides is reported.** A comment (`gitleaks:allow`, `nosem`, `kics-scan ignore`) or an ignore
  file (`.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml`, `kics.config`) no longer makes a
  finding disappear, which the platform took as a repair. The CLI says how many there are and in which files, and
  sends them with `ignored: "suppressed"`. They do not count for `--fail-on`, nor appear in the table, Markdown or SARIF.
- **The generic rule for secrets (`generic-api-key`) is no longer used.** It took any text next to a word such as "key"
  or "token" for a secret, and it was nearly always wrong. The rules for the keys of each provider, private keys and
  tokens stay. A real password or key without a known format is no longer found by it.
- Any 40 hexadecimal digits near the word "sourcegraph", such as a git commit, are no longer called a Sourcegraph token.
- **What only asks for a manual review does not count.** Some SAST rules, most of them of C and C++, are made for an audit
  or are seldom right, and they say so. With a severity below high, their findings are marked `ignored: "review"`: they
  are in the JSON output and in the platform, but not in the table, the reports or `--fail-on`. The same for the generic
  passwords of KICS in a CI pipeline, in a comment, in a JSON file that deploys nothing or that are a variable.
- **What KICS reports only as information keeps that severity and does not count.** It was raised to low. Its findings are
  now `severity: "INFO"` and `ignored: "informative"`: in the JSON output and the platform, not in the table or `--fail-on`.
- The bundled SAST rules are gerion-rules 0.6.0: 489 rules, without 7 that KICS or Gitleaks repeat. An action given as a
  whole URL, as in Forgejo and Gitea, has to be pinned too.
- KICS no longer repeats what Gitleaks or the SAST rules say: the keys of AWS, Slack, Teams, Stripe, Google and SendGrid,
  whole private keys and unpinned actions. Its generic API key is out too. Its generic passwords, tokens, secrets and
  private keys stay.
- The header of a private key without a key, as in the code that reads one, is marked `ignored: "example"` and does not
  count. A value is never judged by how it looks: "test" can be a real password.
- **If a script counts the findings of the JSON output,** leave out those with `ignored`.
- **If you upload results,** update the platform first: an older one shows the hidden findings as any other, and takes
  those of the generic rule as fixed.
- **The CLI says which dependencies it could not check.** Before, a `package.json`, `pyproject.toml`, `Cargo.toml`,
  `Gemfile`, `composer.json`, `Pipfile` or `build.gradle` without its lockfile gave no findings and no warning, and so
  did a dependency without an exact version, such as `django>=3.2,<4`. The same for `Package.swift`, `pubspec.yaml` and
  `mix.exs`, and for `build.sbt`, that the scanner cannot read.
- If the version of a vulnerable dependency is not one, such as `LATEST` or `[13.0.1,)`, the title says
  "version not checked". Its severity does not change and it counts.
- A repository with one of those ignore files is scanned twice with that scanner, and secrets always are. If the second
  scan fails, the CLI warns and gives the result of the first.

## 2.2.1 — 2026-12-23

- The bundled SAST rules are gerion-rules 0.5.0, without 37 PHP and WordPress rules. 33 of them say that they come from
  the VIP Coding Standards, which are GPL-2.0-or-later, and the CLI only ships MIT and Apache-2.0 rules. The other 4
  are in the same file as one of them.
- What only those rules found is no longer reported: any use of `exec()` or `unlink()`, `include` with a variable path,
  the restrictions of WordPress VIP and others. **If you upload results,** the platform takes those findings as fixed.

## 2.2.0 — 2026-12-23

- SAST findings have a readable title and a fix instead of the id of their rule and "Review code logic".
  The id of the rule is in the new field `rule_id`, and in the Markdown and SARIF output. The id of each
  finding does not change, so its history and its dismissals are kept.
  **If a script reads the rule from `title`,** make it read `rule_id`.
  **If you upload results,** update the platform first (Data API and gateway 2.3.0): an older one ignores `rule_id`.
- Bundled rules: gerion-rules 0.4.0, with the same detection as 0.3.1.
- Each SCA finding says in `dependency_groups` whether the dependency is only used to develop or test, for npm,
  Composer, Pipenv, Maven and Poetry 2. With the other manifests it is `null`: not known.

## 2.1.0 — 2026-12-23

### Cryptographic inventory

- `gerion cbom-scan` finds the cryptography of Java, Kotlin and Python code with gerion-cbom 0.9.0 and
  says which of it is weak or quantum-vulnerable. It is an inventory: it creates no findings.
- `scan-all` includes it. If gerion-cbom is not installed, it is skipped with a warning; run
  `make install` again to add it. The JSON output has a new key, `cbom`.
  `--no-cbom`, or `GERION_CBOM=false`, leaves it out.
- The upload has no source code, but it does have file paths, names of keys and subjects of certificates.
- **If you upload results,** update the platform first: one that does not accept CBOMs makes
  `scan-all` exit with code 4.

## 2.0.1 — 2026-12-23

### Fixed

- SAST: in Python, every `execute()` whose argument was not a literal was reported as an SQL
  injection of high severity. Projects that use SQLAlchemy got one for almost every query. Now only
  queries built from strings are reported, also inside `text()` and `raw()`. The rule id changes from
  `openctem.python.sqli.string-built-query` to `gerion.python.sqli.string-built-query`.
- SAST: GitHub Actions that are not pinned to a commit were reported twice, by two rules.

## 2.0.0 — 2026-12-22

Includes 1.2.0, which was not published: coming from 1.1, read that section too.

**Before upgrading:** the Gerion platform must accept `previous_finding_id`. An older one ignores
it: every SAST and IaC finding is closed and created again, and its dismissal is lost.

### Findings keep their id

- The id of a SAST or IaC finding no longer uses the line number, so moving code does not close the
  finding and open another one without its dismissal. It uses the file, the rule and the matched
  code (IaC: the place in the document). Rewriting the vulnerable line still changes it.
- File paths are relative to the repository, whatever the directory the scan runs from. They were
  relative to the current directory, so the same finding had several ids.
- Each finding whose id changed carries `previous_finding_id`, the id that 1.2 gave it. The platform
  renames what it stored and keeps history and dismissals. A finding whose line moved between the
  last scan with 1.2 and the first one with this version cannot be matched and counts as new.
- SAST titles are the rule id (`gerion.python.sqli.string-built-query`). They included the directory
  where the CLI was installed. The ids of your own rules (`--sast-rules <path>`) no longer include
  where the rules are.

### SAST for JavaScript and TypeScript

- gerion-rules 0.3.0 adds 23 rules, most of them for JavaScript and TypeScript: command, SQL, code
  and NoSQL injection, SSRF, XSS in Express, the browser and templates (EJS, Pug, Handlebars, Vue),
  unsafe deserialization, XXE, session cookies, TLS, JWT, CORS and weak cryptography. Another finds
  script injection in GitHub Actions. **A project can report new HIGH findings**, which matters if
  the pipeline uses `--fail-on high`.
- The rule `property-name-from-input` is gone: it reported any copy of properties in a loop.
- The scan warns when the project has code in a language without rules, such as Kotlin or Ruby.
  Before, it looked like code without problems.

### Speed

- SAST takes about 1 second on a small project instead of 10: gerion-rules 0.2.0 ships its 512 rules
  in one JSON file, and Opengrep 2 no longer starts Python.
- The rule `jsp-likely-xss` is gone. It never reported anything on the benchmark.

### Dependencies

- Opengrep 2.2.0, KICS 2.2.3 and OSV-Scanner 2.7.1. Run `make install` again if you do not use the
  container: Opengrep 1.x still works, but it is slower.

## 1.2.0 — 2026-11-13 (not published)

### SAST rules

- Opengrep now runs with rules bundled in the CLI (gerion-rules 0.1.0, 513 rules) instead of
  downloading the Semgrep Registry with `--config auto`. The registry's rules are licensed for
  internal use only; the bundled ones are MIT or Apache-2.0 and need no network access.
  Findings change: on the project benchmark the bundled set covers 93% of the registry's code
  findings, adds rules the registry run did not report, and is as quiet on clean projects.
- `--sast-rules` / `GERION_SAST_RULES` on `sast-scan` and `scan-all`: `gerion` (default),
  `registry` (the previous behaviour; prints the licence notice and needs internet) or a path
  to a rules file or directory. An unknown value fails the scan instead of falling back.
- SAST findings with `HIGH`, `MEDIUM` or `LOW` severity keep it. Only `ERROR`, `WARNING`,
  `INFO` and `CRITICAL` were mapped; the rest became `MEDIUM`.

## 1.1.2 — 2026-11-13

### Fixes

- Malicious packages are reported as `CRITICAL`. OpenSSF records (`MAL-*` in OSV)
  carry no severity, so they fell through to `LOW` and a hostile dependency sat at
  the bottom of the results, below the `--fail-on` threshold of most pipelines.

## 1.1.1 — 2026-11-12

### Fixes

- `gerion report --active-only` now filters on the server. The command sent an
  `active_only` parameter that the reporting endpoint does not know and silently
  ignored, so mitigated and false-positive findings were always returned and could
  crowd active ones out of the 1000-finding limit. It now sends `is_active=true`;
  `--all` sends no filter.

## 1.1.0 — 2026-11-11

### CI behavior changes

- Scanner execution now fails closed. Missing binaries, timeouts, non-success
  scanner exits and missing or invalid reports return `1` instead of looking like
  an empty successful scan. Scans with no applicable input still succeed.
- Scan commands reserve `2` for invalid CLI usage, return `3` for findings at or
  above `--fail-on`, and return `4` for authentication or API delivery failures.
  When conditions overlap, precedence is `1 > 3 > 4`; diagnostics report each
  detected condition. Without `--fail-on`, findings alone do not fail a scan.
- Update pipelines that previously treated `2` as findings or `1` as an API outage.
  Results are emitted or submitted before the severity gate is evaluated.

### Scanning and API integration

- Add `--fail-on` / `GERION_FAIL_ON` with case-insensitive severity thresholds.
- Run all four scanners concurrently by default, with `--sequential` for smaller
  runners. Preserve fixed output order, each scanner's duration and total elapsed
  time. Continue remaining scans after a failure and emit partial results.
- Terminate scanner process groups on timeout, interruption and SIGTERM, and keep
  temporary scanner reports private and remove them after execution.
- Reuse one API login per run and retry once when a cached token is rejected.
- Use real CI build IDs and PR head commit metadata when available; preserve local
  Git metadata when CI variables are empty. Read Git metadata through the git
  executable, including detached checkouts, without requiring GitPython.
- Normalize secrets severities to uppercase. Preserve existing finding IDs to
  retain deduplication, false-positive decisions and finding history.

### Packaging and output

- Use PEP 621 metadata, Hatchling and uv with a tracked lockfile. Remove Poetry,
  Pydantic and GitPython from runtime dependencies.
- Install the container CLI as a regular Python package so premium plugins can be
  discovered through entry points. Precompile Python bytecode and lazily load API
  and PDF dependencies to reduce startup cost.
- Pin scanner downloads and verify checksums; pin the KICS source commit. Bundle
  KICS queries. Versions: Gitleaks 8.30.1, Opengrep 1.33.1, OSV-Scanner 2.7.0,
  KICS 2.2.0.
- Validate API URL/TLS settings and support `GERION_CA_BUNDLE` for private CAs.
- Improve file-write diagnostics and escaping of finding content in reports.

### Companion repositories

- Premium reuses the base image's Python CLI and `gerion` entry point, installs
  only the plugin and motor, and corrects the Compose Dockerfile path. The native
  motor wheel must match the base image's Python 3.13 and target architecture.
- The GitHub Action forwards run and PR event metadata, supports `fail-on`, and
  preserves the CLI exit-code output on failure. Use companion revisions
  containing these changes; they are released separately.
