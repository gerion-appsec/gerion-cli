"""The report of tasks as text: what has to be done, why, how and where. The platform decides everything it says."""
from collections.abc import Iterator
from typing import Any

from gerion_cli.output.formats import markdown_cell, sanitize_verbose_text

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
REASONS = {
    "test": "in tests", "excluded": "excluded by an administrator", "suppressed": "hidden in the repository",
    "example": "not a secret", "review": "for a manual review", "informative": "informative", "retired": "of retired rules",
}


def _amount(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def task_title(task: dict[str, Any]) -> str:
    """What has to be done. The title of a finding already says it, but the one of a dependency is its package."""
    name = str(task.get("name") or "N/A")
    if task.get("scan_type") != "SCA":
        return name
    version = f" {task['version']}" if task.get("version") else ""
    if task.get("fix"):
        return f"Update {name}{version} to {task['fix']}"
    if task.get("without_fix") == task.get("findings"):
        return f"{name}{version}: no fixed version yet"
    return f"Update {name}{version}"


def place_of(location: dict[str, Any]) -> str:
    line = f":{location['line_number']}" if location.get("line_number") else ""
    return f"{location.get('file_path') or 'N/A'}{line}"


def _where(task: dict[str, Any]) -> str:
    """In a few words. It tells apart the tasks with the same title, as the secrets of each file."""
    files = str(task["file_path"]) if task.get("file_path") else _amount(task.get("files") or 0, "file")
    return files if task["findings"] == 1 else f"{files} ({_amount(task['findings'], 'finding')})"


def _notes(task: dict[str, Any], location: dict[str, Any], show_mitigation: bool) -> list[str]:
    """What is only of this place."""
    notes = []
    if location.get("status") not in (None, "Open"):
        notes.append(str(location["status"]).lower())
    if location.get("version") and not task.get("version"):
        notes.append(str(location["version"]))
    if show_mitigation and location.get("mitigation"):
        notes.append(str(location["mitigation"]))
    return notes


def places(task: dict[str, Any], show_mitigation: bool, limit: int | None = None) -> Iterator[str]:
    """One line for each place, and a last one with how many are left."""
    locations = task.get("locations") or []
    shown = locations[:limit]
    for location in shown:
        yield " — ".join([place_of(location), *_notes(task, location, show_mitigation)])
    if len(shown) < len(locations):
        yield f"and {len(locations) - len(shown)} more places"
    elif task.get("findings_left"):
        yield f"and {_amount(task['findings_left'], 'more finding')}"


def vulnerability_line(vulnerability: dict[str, Any]) -> str:
    severity = f" ({vulnerability['severity'].lower()})" if vulnerability.get("severity") else ""
    summary = f": {vulnerability['summary']}" if vulnerability.get("summary") else ""
    return f"{vulnerability['id']}{severity}{summary}"


def why_lines(task: dict[str, Any]) -> list[str]:
    if task.get("vulnerabilities"):
        return [vulnerability_line(vulnerability) for vulnerability in task["vulnerabilities"]]
    return sanitize_verbose_text(task["description"]).strip().splitlines() if task.get("description") else []


def facts(task: dict[str, Any]) -> list[str]:
    """What helps to decide the order and to look for more."""
    said = [task.get("scan_type") or "N/A", _amount(task.get("findings") or 0, "finding")]
    if task.get("status") not in (None, "Open"):
        said.append(str(task["status"]).lower())
    if task.get("fixed"):
        said.append(f"{task['fixed']} already fixed")
    if task.get("reachability"):
        said.append(f"reachability: {str(task['reachability']).lower()}")
    if task.get("hidden_severity"):
        said.append(f"what does not count includes one {str(task['hidden_severity']).lower()}")
    if task.get("first_found"):
        said.append(f"since {str(task['first_found'])[:10]}")
    if task.get("rule_id"):
        said.append(str(task["rule_id"]))
    return said + list(dict.fromkeys(str(cwe).partition(":")[0] for cwe in task.get("cwe") or []))


def summary_lines(report: dict[str, Any]) -> list[tuple[str, str]]:
    """The state of the branch, as pairs of a name and its value."""
    [branch, *others] = report["branches"]
    by_severity = ", ".join(f"{count} {name.lower()}" for name in SEVERITIES if (count := report["severities"].get(name)))
    lines = [("Tasks", f"{report['tasks']} ({by_severity})" if by_severity else "None")]
    if report["findings"]:
        lines.append(("Findings", f"{report['findings']}, which are fixed with those tasks"))
    if not others and branch.get("score") is not None:
        lines.append(("Security score", f"{branch['score']} / 100, grade {branch.get('grade')}"))
    if report["not_counted"]:
        left_out = ", ".join(f"{count} {REASONS.get(reason, reason)}" for reason, count in report["not_counted"].items())
        lines.append(("Not counted", left_out))
    if not others:
        scans = ", ".join(
            f"{scan['scan_type']} {str(scan.get('created_at') or '')[:10]}"
            + (f" ({scan['commit_hash'][:8]})" if scan.get("commit_hash") else "")
            for scan in branch["scans"]
        )
        lines.append(("Last scans", scans or "None"))
    if report["total"] < report["tasks"]:
        lines.append(("Described below", f"{report['total']}, the ones of the chosen severity or above"))
    return lines


def _quoted(lines: list[str]) -> list[str]:
    """The text comes from the scanned code or from an advisory: it cannot start a section of the report."""
    return [f"> {line}".rstrip() for line in lines]


def tasks_to_markdown(
    report: dict[str, Any], repository: str, branch: str, date: str, include_description: bool, include_mitigation: bool
) -> str:
    lines = ["# Gerion Security Report", "", f"- **Repository:** {repository}", f"- **Branch:** {branch}", f"- **Date:** {date}"]
    lines += [f"- **{name}:** {value}" for name, value in summary_lines(report)]
    if not report["described"]:
        return "\n".join([*lines, "", "Nothing to do." if not report["tasks"] else "", ""])
    lines += ["", "| # | Severity | Task | Type | Where |", "| ---: | :--- | :--- | :--- | :--- |"]
    for number, task in enumerate(report["described"], 1):
        cells = (number, task["severity"], task_title(task), task["scan_type"], _where(task))
        lines.append("| " + " | ".join(markdown_cell(cell) for cell in cells) + " |")
    for number, task in enumerate(report["described"], 1):
        lines += ["", f"## {number}. {task['severity']}: {markdown_cell(task_title(task))}", "", markdown_cell(" · ".join(facts(task)))]
        if include_description and (why := why_lines(task)):
            lines += ["", "**Why**", "", *(_quoted(why) if not task.get("vulnerabilities") else [f"- {markdown_cell(w)}" for w in why])]
        if include_mitigation and task.get("mitigation"):
            lines += ["", f"**Fix:** {markdown_cell(task['mitigation'])}"]
        lines += ["", "**Where**", ""]
        lines += [f"- {'[ ] ' if not place.startswith('and ') else ''}{markdown_cell(place)}" for place in places(task, include_mitigation)]
    return "\n".join([*lines, ""])


def as_pdf_findings(report: dict[str, Any], include_mitigation: bool) -> list[dict[str, Any]]:
    """The tasks with the fields that the PDF draws."""
    return [{
        "title": task_title(task), "severity": task["severity"], "scan_type": task["scan_type"],
        "status": {"Open": "Active"}.get(task["status"], task["status"]),
        "description": "\n".join(why_lines(task)), "mitigation": task.get("mitigation"),
        "locations": list(places(task, include_mitigation)),
    } for task in report["described"]]
