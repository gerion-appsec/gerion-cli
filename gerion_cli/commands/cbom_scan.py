import json
from typing import Any

import typer

from gerion_cli.commands.base import execute_tool
from gerion_cli.core import (
    CLIENT_ID,
    LogLevel,
    SecretString,
    error,
    get_metadata,
    info,
    panel,
    set_log_level,
    warning,
)
from gerion_cli.output import cbom_table
from gerion_cli.tools import Cbom, ToolError, run_cbom_tool


def cbom_options(metadata: dict[str, Any]) -> dict[str, Any]:
    """Arguments of run_cbom_tool: in a container the directory is called /code, so name the repository."""
    return {} if metadata["repository_name"] == "local" else {"name": metadata["repository_name"]}


def report_coverage(cbom: Cbom) -> None:
    """Say what was not scanned: an empty inventory does not mean that there is no cryptography."""
    values = {p["name"]: p.get("value") for p in cbom.document.get("metadata", {}).get("properties", [])}
    scanned, failed, unreadable = (
        int(values.get(f"gerion:cbom:{name}") or 0) for name in ("files-scanned", "files-failed", "walk-errors")
    )
    if failed or unreadable:
        warning(f"Partial cryptographic inventory: {failed} files failed and {unreadable} paths could not be read.")
    elif not scanned:
        warning("There is no Java, Kotlin or Python code to look for cryptography in.")


def deliver_cbom(
    cbom: Cbom, metadata: dict[str, Any], api_url: str | None, client_id: str, api_key: SecretString
) -> bool:
    """Upload the CBOM or, without credentials, print it. True if the upload was attempted and failed."""
    if all([api_url, client_id, api_key]):
        # Imported here so commands that never talk to the API do not load httpx.
        from gerion_cli.api import send_cbom_to_api

        if send_cbom_to_api(cbom, metadata, api_url, client_id, api_key):
            return False
        warning("The cryptographic inventory will be displayed in console only.")
        cbom_table(cbom.report["verdicts"], cbom.document)
        return True
    if not api_key:
        warning("No API key provided. Results will not be sent to the API.")
    cbom_table(cbom.report["verdicts"], cbom.document)
    return False


def cbom_scan(
    code_path: str = typer.Argument(".", help="Path to the code directory to scan", show_default=True),
    api_url: str = typer.Option(None, "--api-url", "-a", envvar="GERION_API_URL", help="API Gateway URL for sending results"),
    client_id: str = typer.Option(None, "--client-id", "-i", envvar="GERION_CLIENT_ID", help=f"Client ID for API authentication (default: {CLIENT_ID})"),
    api_key: str = typer.Option(None, "--api-key", "-k", envvar="GERION_API_KEY", hide_input=True, help="M2M API key for authentication"),
    output_file: str = typer.Option(None, "--output-file", "-o", help="Save the CycloneDX document to a file (disables API sending)"),
    timeout: int = typer.Option(180, "--timeout", "-t", help="Tool execution timeout in seconds"),
    log_level: LogLevel = typer.Option(LogLevel.INFO, "--log-level", "-l", help="Set the logging level")
):
    """
    Find the cryptography of Java, Kotlin and Python code and judge it with NIST IR 8547.

    The result is an inventory (CBOM), not findings: it has no severities and never
    fails the command. Weak cryptography is broken today; quantum-vulnerable
    cryptography has a year by which to migrate it.
    """
    set_log_level(log_level)
    metadata = get_metadata(code_path=code_path)
    try:
        cbom, metadata["scan_duration"] = execute_tool(
            "gerion-cbom", run_cbom_tool, code_path, timeout, **cbom_options(metadata)
        )
    except ToolError as e:
        error(f"CBOM scan failed: {e}")
        raise typer.Exit(1) from None

    results = cbom.report.get("summary", {}).get("results", {})
    panel(
        "CBOM Scan Summary",
        f"Repository: {metadata['repository_name']}\n"
        f"Branch: {metadata['branch_name']}\n"
        f"Cryptographic assets: {len(cbom.report['verdicts'])}\n"
        f"Weak: {results.get('weak', 0)}\n"
        f"Quantum-vulnerable: {results.get('quantum-vulnerable', 0)}\n"
        f"Duration: {metadata['scan_duration']}s",
    )
    report_coverage(cbom)

    if output_file:
        try:
            with open(output_file, "w", encoding="utf-8") as file:
                json.dump(cbom.document, file, indent=2)
        except OSError as e:
            error(f"Could not write output file '{output_file}': {e.strerror or e}")
            raise typer.Exit(1) from None
        info(f"CBOM saved to {output_file} (CycloneDX)")
    elif deliver_cbom(cbom, metadata, api_url, client_id or CLIENT_ID, SecretString.from_typer_option(api_key)):
        error("The CBOM could not be uploaded to the API; it was not stored.")
        raise typer.Exit(4)
