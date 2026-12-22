"""
Console table functionality for Gerion CLI.
"""

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from gerion_cli.core.logging import success

console = Console()


def _cell(value) -> str:
    """Cell text from scanned repos or scanner output: escaped so it is never parsed as Rich markup."""
    return escape(str(value))


def findings_table(findings: list[dict], scan_type: str = "Security"):
    """
    Display findings in a formatted table, sorted by severity.
    
    Args:
        findings: List of finding dictionaries
        scan_type: Type of scan (e.g., "Secrets", "SCA")
    """
    if not findings:
        success("No security findings detected")
        return

    # Sort findings by severity (Critical > High > Medium > Low > Info)
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

    def sort_key(finding):
        severity = finding.get('severity') or 'Info'
        # Normalize severity to handle case variations
        severity_normalized = severity.capitalize()
        return severity_order.get(severity_normalized, 5)

    sorted_findings = sorted(findings, key=sort_key)

    # Create table
    table = Table(title=f"{scan_type} Findings", show_header=True, header_style="bold magenta")

    # Add columns based on scan type
    if scan_type == "Secrets":
        # Check if any finding has confidence
        has_premium = any(f.get('confidence') for f in findings)

        table.add_column("Severity", style="bold")
        if has_premium:
            table.add_column("Confidence", style="bold yellow")
        table.add_column("Title", style="bold")
        table.add_column("File:Line", style="cyan")

        for finding in sorted_findings:
            severity = finding.get('severity') or 'Info'
            # Normalize severity for consistent display
            severity_normalized = severity.capitalize()
            severity_color = {
                'Critical': 'bright_black',
                'High': 'red',
                'Medium': 'yellow',
                'Low': 'green',
                'Info': 'blue'
            }.get(severity_normalized, 'white')

            row = [
                f"[{severity_color}]{_cell(severity_normalized)}[/{severity_color}]"
            ]
            if has_premium:
                row.append(_cell(finding.get('confidence') or 'N/A'))

            row.extend([
                _cell(finding.get('title', 'N/A')),
                _cell(f"{finding.get('file_path', 'N/A')}:{finding.get('line_number', 'N/A')}")
            ])
            table.add_row(*row)
    elif scan_type == "SAST":
        # Check if any finding has reachability
        has_premium = any(f.get('reachability') for f in sorted_findings)

        table.add_column("Severity", style="bold")
        if has_premium:
            table.add_column("Risk", style="bold magenta")
            table.add_column("Reachab.", style="bold yellow")
            table.add_column("Conf.", style="bold cyan")

        table.add_column("Rule", style="bold")
        table.add_column("File:Line", style="cyan")

        for finding in sorted_findings:
            severity = finding.get('severity') or 'Info'
            severity_normalized = severity.capitalize()
            severity_color = {
                'Critical': 'bright_black',
                'High': 'red',
                'Medium': 'yellow',
                'Low': 'green',
                'Info': 'blue'
            }.get(severity_normalized, 'white')

            row = [
                f"[{severity_color}]{_cell(severity_normalized)}[/{severity_color}]"
            ]
            if has_premium:
                row.append(_cell(finding.get('risk_score', 'N/A')))
                row.append(_cell(finding.get('reachability', 'N/A')))
                row.append(_cell(finding.get('confidence', 'N/A')))

            row.extend([
                _cell(finding.get('title', 'N/A')), # Rule ID is title
                _cell(f"{finding.get('file_path', 'N/A')}:{finding.get('line_number', 'N/A')}")
            ])
            table.add_row(*row)
    elif scan_type == "IaC":
        table.add_column("Severity", style="bold")
        table.add_column("ID/Title", style="bold")
        table.add_column("File:Line", style="cyan")
        table.add_column("Status", style="magenta")
        for finding in sorted_findings:
            severity = finding.get('severity') or 'Info'
            severity_normalized = severity.capitalize()
            severity_color = {
                'Critical': 'bright_black',
                'High': 'red',
                'Medium': 'yellow',
                'Low': 'green',
                'Info': 'blue'
            }.get(severity_normalized, 'white')
            table.add_row(
                f"[{severity_color}]{_cell(severity_normalized)}[/{severity_color}]",
                _cell(finding.get('title', 'N/A')),
                _cell(f"{finding.get('file_path', 'N/A')}:{finding.get('line_number', 'N/A')}"),
                _cell((finding.get('mitigation') or 'N/A')[:40])  # Show first 40 chars of mitigation/status
            )
    else:  # SCA
        has_premium = any(f.get('reachability') for f in findings)

        table.add_column("Severity", style="bold")
        if has_premium:
            table.add_column("Risk Score", style="bold magenta")
            table.add_column("Reachability", style="bold yellow")
        table.add_column("CVEs", style="bold")
        table.add_column("Component", style="cyan")
        table.add_column("Fix", style="green")
        table.add_column("File", style="cyan")

        for finding in sorted_findings:
            severity = finding.get('severity') or 'Info'
            severity_normalized = severity.capitalize()
            severity_color = {
                'Critical': 'bright_black',
                'High': 'red',
                'Medium': 'yellow',
                'Low': 'green',
                'Info': 'blue'
            }.get(severity_normalized, 'white')

            component = f"{finding.get('component_name', 'N/A')} {finding.get('component_version', '')}"

            cve_value = finding.get('cve', [])
            if isinstance(cve_value, list):
                if len(cve_value) == 0:
                    cve_display = 'N/A'
                elif len(cve_value) == 1:
                    cve_display = cve_value[0]
                else:
                    cve_display = f"{cve_value[0]} +{len(cve_value) - 1}"
            else:
                cve_display = str(cve_value) if cve_value else 'N/A'

            fix_display = finding.get('component_fix') or 'No fix'

            row = [
                f"[{severity_color}]{_cell(severity_normalized)}[/{severity_color}]"
            ]
            if has_premium:
                risk_score = _cell(finding.get('risk_score') or 'N/A')
                reachability = _cell(finding.get('reachability') or 'N/A')
                row.extend([risk_score, reachability])

            row.extend([
                _cell(cve_display),
                _cell(component),
                _cell(fix_display),
                _cell(finding.get('file_path', 'N/A'))
            ])

            table.add_row(*row)

    console.print(table)


_VERDICT_STYLES = {
    "weak": "red", "quantum-vulnerable": "yellow", "unknown": "magenta", "quantum-safe": "green", "na": "white",
}


def cbom_table(verdicts: list[dict], document: dict):
    """Display the assets that a policy judged, the most urgent first."""
    if not verdicts:
        success("No cryptographic assets found")
        return

    urgency = list(_VERDICT_STYLES)
    places = {
        component.get("bom-ref"): component.get("evidence", {}).get("occurrences", [])
        for component in document.get("components", [])
    }
    table = Table(title="Cryptographic Inventory", show_header=True, header_style="bold magenta")
    table.add_column("Verdict", style="bold")
    table.add_column("Migrate by")
    table.add_column("Asset", style="bold")
    table.add_column("Type")
    table.add_column("File:Line", style="cyan")

    def sort_key(verdict):
        result = verdict["result"]
        return (urgency.index(result) if result in urgency else len(urgency), str(verdict.get("name")))

    for verdict in sorted(verdicts, key=sort_key):
        style = _VERDICT_STYLES.get(verdict["result"], "white")
        occurrences = places.get(verdict.get("bom-ref"), [])
        place = "N/A"
        if occurrences:
            first = occurrences[0]
            place = f"{first.get('location')}:{first['line']}" if first.get("line") else str(first.get("location"))
            if len(occurrences) > 1:
                place += f" +{len(occurrences) - 1}"
        deadline = "now" if verdict["result"] == "weak" else verdict.get("deadline") or "-"
        table.add_row(
            f"[{style}]{_cell(verdict['result'])}[/{style}]", _cell(deadline), _cell(verdict.get("name")),
            _cell(verdict.get("assetType")), _cell(place),
        )
    console.print(table)
