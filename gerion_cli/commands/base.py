import time
from collections import Counter
from collections.abc import Callable
from functools import cache
from importlib.metadata import entry_points
from typing import Any

import typer

from gerion_cli.core import (
    CLIENT_ID,
    FailOn,
    LogLevel,
    OutputFormat,
    SecretString,
    debug,
    error,
    get_metadata,
    get_scan_root,
    info,
    panel,
    set_log_level,
    warning,
)
from gerion_cli.output import findings_table, resolve_file_format, save_to_file
from gerion_cli.tools import ToolError
from gerion_cli.tools.suppressions import EXAMPLE, INFORMATIVE, REVIEW, SUPPRESSED

FAIL_ON_OPTION = typer.Option(
    None, "--fail-on", envvar="GERION_FAIL_ON", case_sensitive=False,
    help="Exit with code 3 if any finding has at least this severity (default: never fail on findings)",
)

SAST_RULES_OPTION = typer.Option(
    "gerion", "--sast-rules", envvar="GERION_SAST_RULES",
    help="Opengrep rules: 'gerion' (bundled, redistributable licences), 'registry' (Semgrep Registry: "
         "licensed for internal use only, needs internet) or a path to a rules file or directory",
)

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def count_findings_at_or_above(findings: list[dict[str, Any]], threshold: FailOn) -> int:
    """Findings that count with severity >= threshold; unknown or missing severities are LOW."""
    minimum = _SEVERITY_RANK[threshold.upper()]
    return sum(
        _SEVERITY_RANK.get(str(finding.get("severity") or "").upper(), 1) >= minimum
        for finding in findings if not finding.get("ignored")
    )


def report_ignored(findings: list[dict[str, Any]]) -> int:
    """Say what is left out of the tables, the reports and --fail-on, and return how many findings do count."""
    reasons = Counter(finding.get("ignored") for finding in findings)
    if reasons[SUPPRESSED]:
        files = Counter(finding["file_path"] for finding in findings if finding.get("ignored") == SUPPRESSED)
        shown = ", ".join(f"{path} ({n})" for path, n in files.most_common(5))
        more = f" and {len(files) - 5} more files" if len(files) > 5 else ""
        warning(f"The repository hides {reasons[SUPPRESSED]} finding(s), with comments or ignore files: {shown}{more}. "
                "They do not count, and the JSON output and the platform show them.")
    if reasons[EXAMPLE]:
        info(f"{reasons[EXAMPLE]} match(es) that look like secrets are the header of a key without the key: they do not count.")
    if reasons[REVIEW]:
        info(f"{reasons[REVIEW]} finding(s) are places to review by hand, of rules made for an audit or passwords outside "
             "of a deployment: they do not count, and the JSON output and the platform show them.")
    if reasons[INFORMATIVE]:
        info(f"{reasons[INFORMATIVE]} finding(s) are only informative for KICS: they do not count, and the JSON output and "
             "the platform show them.")
    return reasons[None]


def finish_scan(
    findings: list[dict[str, Any]],
    fail_on: FailOn | None,
    *,
    scan_failed: bool = False,
    upload_failed: bool = False,
) -> None:
    """Report the severity gate and exit with precedence: scan (1), findings (3), API (4)."""
    threshold_met = False
    if fail_on is not None:
        count = count_findings_at_or_above(findings, fail_on)
        threshold_met = count > 0
        if threshold_met:
            error(f"{count} finding(s) with severity {fail_on.upper()} or higher (--fail-on {fail_on.value}).")
        else:
            info(f"No findings with severity {fail_on.upper()} or higher (--fail-on {fail_on.value}).")
    if scan_failed:
        raise typer.Exit(1)
    if threshold_met:
        raise typer.Exit(3)
    if upload_failed:
        raise typer.Exit(4)


@cache
def _discover_enrichers():
    """
    Discover and instantiate premium enrichers via entry_points.

    Cached: scan-all enriches four scans, and the entry_points lookup scans every
    installed distribution.
    """
    eps = entry_points(group="gerion.enrichers")
    enrichers = []
    for ep in eps:
        try:
            cls = ep.load()
            enrichers.append(cls())
        except Exception as e:
            warning(f"Failed to load enricher '{ep.name}': {e}")
    return enrichers


def execute_tool(
    tool_name: str,
    tool_runner: Callable[..., Any],
    code_path: str,
    timeout: int,
    **runner_kwargs: Any,
) -> tuple[Any, float]:
    """
    Run one scanner and return (raw output, duration in seconds).

    Raises:
        ToolError: the scanner could not run or failed; there is no trustworthy result.
    """
    info(f"Running {tool_name} scan...")
    start_time = time.time()
    try:
        tool_output = tool_runner(code_path, timeout=timeout, **runner_kwargs)
    except ToolError:
        raise
    except Exception as e:
        raise ToolError(f"unexpected error running {tool_name}: {e}") from e
    scan_duration = round(time.time() - start_time, 2)
    # Scanners may run concurrently (scan-all): name the tool in the result line.
    found = f"found {len(tool_output)} potential issues" if isinstance(tool_output, list) else "finished"
    info(f"{tool_name} {found} in {scan_duration}s")
    return tool_output, scan_duration


def build_results(
    scan_type: str,
    tool_output: Any,
    tool_parser: Callable[[Any, dict[str, Any], str], list[dict[str, Any]]],
    metadata: dict[str, Any],
    code_path: str,
) -> dict[str, Any]:
    """Parse and enrich a scanner's raw output into {'metadata', 'findings'}."""
    findings = tool_parser(tool_output, metadata, get_scan_root(code_path))

    # Premium enrichment hook (entry_points)
    enrichers = _discover_enrichers()
    if enrichers:
        info(f"Enriching findings with {len(enrichers)} plugins...")
        for enricher in enrichers:
            try:
                findings = enricher.enrich(
                    findings,
                    code_path,
                    scan_type,
                    raw_output=tool_output
                )
            except Exception as e:
                warning(f"Enricher failed: {e}")

    results = {'metadata': metadata, 'findings': findings}
    counted = report_ignored(findings)

    panel(
        f"{scan_type} Scan Summary",
        f"Repository: {metadata['repository_name']}\n"
        f"Branch: {metadata['branch_name']}\n"
        f"Commit: {metadata['commit_hash'][:8] if metadata['commit_hash'] else 'N/A'}\n"
        f"Findings: {counted}\n"
        f"Duration: {metadata['scan_duration']}s",
        "blue"
    )
    return results


def write_output_file(results: dict[str, Any], output_file: str, format: OutputFormat | None) -> None:
    """Save results to --output-file; exit 1 with a clear error if it cannot be written."""
    try:
        save_to_file(results, output_file, resolve_file_format(output_file, format))
    except OSError as e:
        error(f"Could not write output file '{output_file}': {e.strerror or e}")
        raise typer.Exit(1) from None


def dispatch_results(
    results: dict[str, Any],
    scan_type: str,
    api_url: str | None,
    client_id: str | None,
    api_key: SecretString,
    output_file: str | None,
    format: OutputFormat | None,
) -> bool:
    """
    Returns True when delivery to the API was attempted but failed
    (callers must then exit non-zero); False otherwise, including console mode.

    Output Priority:
    1. Output File -> Save to file (no table, no API)
    2. Format (explicitly requested) -> Print formatted output (no table, no API)
    3. API -> Send to API (fallback to table if failed)
    4. Fallback -> Print table (console mode)
    """
    if output_file:
        write_output_file(results, output_file, format)
        debug("Results saved to file. Console output and API sending suppressed.")

    elif format:
        # If format is provided and output_file is NOT set, print to stdout.
        if format == OutputFormat.TABLE:
            findings_table(results['findings'], scan_type)
            return False

        try:
            from gerion_cli.output import print_formatted
            print_formatted(results, format)
            debug(f"Results printed to console in {format} format.")
        except Exception as e:
            error(f"Error printing results: {e}")
            findings_table(results['findings'], scan_type)

    elif all([api_url, client_id, api_key]):
        # Imported here so commands that never talk to the API do not load httpx.
        from gerion_cli.api import send_to_api

        success_result = send_to_api(results, api_url, client_id, api_key)
        if not success_result:
            warning("Results will be displayed in console only.")
            findings_table(results['findings'], scan_type)
            return True
    else:
        # Fallback: Local console mode.
        if not api_key:
            warning("No API key provided. Results will not be sent to the API.")
        findings_table(results['findings'], scan_type)
    return False


def run_scan(
    scan_type: str,
    tool_name: str,
    tool_runner: Callable[..., Any],
    tool_parser: Callable[[Any, dict[str, Any], str], list[dict[str, Any]]],
    code_path: str,
    api_url: str | None,
    client_id: str | None,
    api_key: str | None,
    output_file: str | None,
    format: OutputFormat,
    timeout: int,
    log_level: LogLevel,
    fail_on: FailOn | None = None,
    **runner_kwargs: Any
):
    """
    Base function to run a security scan using a specified tool runner and parser.

    Exits with code 1 for scanner or command errors, 3 when --fail-on is met,
    or 4 when API delivery fails. Results are emitted before evaluating the gate.
    Precedence is 1 > 3 > 4; invalid CLI arguments use Typer's code 2.
    """
    set_log_level(log_level)
    api_key_string = SecretString.from_typer_option(api_key)
    # Use default client_id if not provided
    effective_client_id = client_id or CLIENT_ID

    info(f"Starting {scan_type} scan...")
    debug(f"Scanning code path: {code_path}")

    metadata = get_metadata(code_path=code_path)
    metadata['scan_type'] = scan_type
    debug("Metadata collected successfully")

    try:
        tool_output, metadata['scan_duration'] = execute_tool(
            tool_name, tool_runner, code_path, timeout, **runner_kwargs
        )
    except ToolError as e:
        error(f"{scan_type} scan failed: {e}")
        raise typer.Exit(1) from None

    results = build_results(scan_type, tool_output, tool_parser, metadata, code_path)
    upload_failed = dispatch_results(
        results, scan_type, api_url, effective_client_id, api_key_string, output_file, format
    )
    if upload_failed:
        error(f"{scan_type} results could not be uploaded to the API; the findings above were not stored.")
    finish_scan(results['findings'], fail_on, upload_failed=upload_failed)
    return results
