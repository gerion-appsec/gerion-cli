import typer

from gerion_cli.commands.base import FAIL_ON_OPTION, SAST_RULES_OPTION, run_scan
from gerion_cli.core import CLIENT_ID, FailOn, LogLevel, OutputFormat
from gerion_cli.tools import parse_sast_tool_output, run_sast_tool


def sast_scan(
    code_path: str = typer.Argument(".", help="Path to the code directory to scan", show_default=True),
    api_url: str = typer.Option(None, "--api-url", "-a", envvar="GERION_API_URL", help="API Gateway URL for sending results"),
    client_id: str = typer.Option(None, "--client-id", "-i", envvar="GERION_CLIENT_ID", help=f"Client ID for API authentication (default: {CLIENT_ID})"),
    api_key: str = typer.Option(None, "--api-key", "-k", envvar="GERION_API_KEY", hide_input=True, help="M2M API key for authentication"),
    output_file: str = typer.Option(None, "--output-file", "-o", help="Save results to a file (disables API sending)"),
    format: OutputFormat = typer.Option(None, "--format", "-f", help="Output format for file saving or stdout (json, markdown, sarif)"),
    timeout: int = typer.Option(180, "--timeout", "-t", help="Tool execution timeout in seconds"),
    fail_on: FailOn = FAIL_ON_OPTION,
    sast_rules: str = SAST_RULES_OPTION,
    log_level: LogLevel = typer.Option(LogLevel.INFO, "--log-level", "-l", help="Set the logging level")
):
    """
    Scan codebase for security vulnerabilities using Opengrep (SAST).
    
    This command performs a Static Application Security Testing (SAST) using Opengrep to identify
    potential vulnerabilities in the code. If Premium is active, it also performs 
    Deep Reachability Analysis using Atom.
    """
    run_scan(
        scan_type="SAST",
        tool_name="Opengrep",
        tool_runner=run_sast_tool,
        tool_parser=parse_sast_tool_output,
        code_path=code_path,
        api_url=api_url,
        client_id=client_id,
        api_key=api_key,
        output_file=output_file,
        format=format,
        timeout=timeout,
        log_level=log_level,
        fail_on=fail_on,
        rules=sast_rules,
    )
