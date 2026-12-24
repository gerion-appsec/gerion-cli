"""
Parsing functionality for security tool outputs.
"""
import hashlib
import os
import re
from collections import Counter
from datetime import datetime
from functools import cmp_to_key, lru_cache

from packaging.version import InvalidVersion, Version

from gerion_cli.tools.unchecked import is_version

secrets_severity = 'HIGH'

# Premium features are now handled via entry_points (FindingEnricher).

# Aux functions
def generate_finding_template(metadata):
    return {
        'finding_id': None,
        'previous_finding_id': None,
        'title': None,
        'description': None,
        'mitigation': None,
        'severity': None,
        'security_scope': None,
        'scan_type': None,
        'repository_name': metadata['repository_name'],
        'branch_name': metadata['branch_name'],
        'build_id': metadata['build_id'],
        'code_path': metadata['code_path'],
        'commit_hash': metadata['commit_hash'],
        'commit_author': metadata['commit_author'],
        'file_path': None,
        'line_number': None,
        'component_name': None,
        'component_version': None,
        'component_fix': None,
        'dependency_groups': None,
        # Why it does not count: 'suppressed' in the repository, or 'example'. None is that it does
        'ignored': None,
        'active': True,
        'mitigated': False,
        'false_positive': False,
        'creation_date': datetime.now().isoformat(),
        'last_update_date': datetime.now().isoformat(),
        'cwe': None,
        'cve': None,
        'mitigated_on_build_id': None,
        'trace': None,
        'confidence': None,
        'reachability': None,
        'risk_score': None,
        'score_breakdown': None
    }

def generate_unique_id(strings):
    # Concatenate all strings in the list
    concatenated_string = ''.join(strings)

    # Encode the concatenated string to bytes (required for hashing)
    encoded_string = concatenated_string.encode('utf-8')

    # Create a SHA-256 hash object
    sha256_hash = hashlib.sha256()

    # Update the hash object with the encoded string
    sha256_hash.update(encoded_string)

    # Get the hexadecimal representation of the hash and truncate it to 8 characters
    truncated_hash_hex = sha256_hash.hexdigest()[:12]

    return truncated_hash_hex

def repository_path(path: str, root: str | None) -> str:
    """`path` relative to `root`; unchanged if it is not inside."""
    if not root:
        return path
    relative = os.path.relpath(os.path.realpath(path), root)
    return path if relative.startswith('..') else relative.replace(os.sep, '/')


def finding_ids(strings: list[str], previous: list[str]) -> dict:
    """
    The id of a finding and, if it is another, the one that 1.2 gave it: the platform
    renames what it stored, so the finding keeps its history and its dismissal.
    """
    finding_id, previous_id = generate_unique_id(strings), generate_unique_id(previous)
    return {'finding_id': finding_id, 'previous_finding_id': None if previous_id == finding_id else previous_id}


_SUPPRESSION_COMMENT = re.compile(r'(#|//|/\*|<!--|--)\s*(nosem(grep)?|noopengrep)\b.*$', re.MULTILINE)


def _code_fingerprint(code: str) -> str:
    """The code without spaces or suppression comments, so neither changes the id."""
    return re.sub(r'\s+', '', _SUPPRESSION_COMMENT.sub('', code))


REDACTED = "[REDACTED]"
MAX_VISIBLE_PER_SIDE = 4


def redact_text(text, visible_percent=0.25):
    """
    Redacts a secret for display, keeping a hint of its start and end.

    At most visible_percent of the value is revealed in total, and never more than
    MAX_VISIBLE_PER_SIDE characters per side; values too short for that are fully masked.
    """
    if not text:
        return text

    side_len = min(MAX_VISIBLE_PER_SIDE, int(len(text) * visible_percent) // 2)
    if side_len < 1:
        return REDACTED

    return f"{text[:side_len]}...{REDACTED}...{text[-side_len:]}"

SEVERITY_RANK = {
    'CRITICAL': 4,
    'HIGH': 3,
    'MEDIUM': 2,
    'LOW': 1,
}

def _resolve_severity(severity_raw: str) -> str:
    severity_map = {
        'CRITICAL': 'CRITICAL',
        'HIGH': 'HIGH',
        'MEDIUM': 'MEDIUM',
        'MODERATE': 'MEDIUM',
        'LOW': 'LOW',
        'UNKNOWN': 'LOW',
        'INFO': 'LOW',
    }
    return severity_map.get((severity_raw or '').upper(), 'LOW')


# GIT ranges carry commit hashes as "fixed" events, which are not versions.
_VERSION_RANGE_TYPES = ('ECOSYSTEM', 'SEMVER')
_NUMERIC_VERSION_PREFIX = re.compile(r'\d+(?:\.\d+)*')


def _normalize_version(version: str) -> str:
    version = str(version).strip()
    if version[:1] in ('v', 'V') and version[1:2].isdigit():
        return version[1:]
    return version


def _numeric_version(version: str) -> tuple[int, ...] | None:
    match = _NUMERIC_VERSION_PREFIX.match(version)
    return tuple(int(part) for part in match.group().split('.')) if match else None


# Advisories repeat the same few versions many times: cache the parsed comparisons.
@lru_cache(maxsize=4096)
def compare_versions(a: str, b: str) -> int | None:
    """
    Compare two versions from any ecosystem: -1, 0 or 1, or None if they are not comparable.

    PEP 440 is used when both versions parse (it also understands most SemVer
    prereleases); otherwise the leading numeric part is compared, so Maven
    "1.2.3.Final" or Go "v1.2.3" still order sensibly.
    """
    a, b = _normalize_version(a), _normalize_version(b)
    try:
        va, vb = Version(a), Version(b)
        return (va > vb) - (va < vb)
    except InvalidVersion:
        pass
    na, nb = _numeric_version(a), _numeric_version(b)
    if na is None or nb is None:
        return None
    width = max(len(na), len(nb))
    na, nb = na + (0,) * (width - len(na)), nb + (0,) * (width - len(nb))
    return (na > nb) - (na < nb)


_version_sort_key = cmp_to_key(lambda a, b: compare_versions(a, b) or 0)


def _applicable_fixed_version(vuln: dict, pkg_name: str, pkg_ecosystem: str, pkg_version: str) -> str | None:
    """
    Return the smallest fixed version greater than the installed one.

    Advisories list one affected entry or range per maintained branch (e.g. Django
    3.2.20 / 4.1.10 / 4.2.3), so every matching entry and range is considered and
    fixes at or below the installed version (other branches) are ignored.
    """
    candidates = []
    for affected in vuln.get('affected', []):
        aff_pkg = affected.get('package', {})
        if aff_pkg.get('name') != pkg_name:
            continue
        if pkg_ecosystem and aff_pkg.get('ecosystem') and pkg_ecosystem != aff_pkg.get('ecosystem'):
            continue
        for version_range in affected.get('ranges', []):
            if version_range.get('type') not in _VERSION_RANGE_TYPES:
                continue
            for event in version_range.get('events', []):
                fixed = event.get('fixed')
                if fixed and (compare_versions(fixed, pkg_version) or 0) > 0:
                    candidates.append(fixed)
    return min(candidates, key=_version_sort_key) if candidates else None


def _extract_severity_for_vuln(vuln: dict, pkg_name: str, pkg_ecosystem: str) -> str:
    # OpenSSF malicious-package records (MAL-*) carry no severity: the package itself is hostile
    if str(vuln.get('id', '')).startswith('MAL-'):
        return 'CRITICAL'

    severity_raw = vuln.get('database_specific', {}).get('severity')

    if not severity_raw:
        for affected in vuln.get('affected', []):
            aff_pkg = affected.get('package', {})
            if aff_pkg.get('name') == pkg_name:
                if pkg_ecosystem and aff_pkg.get('ecosystem') and pkg_ecosystem != aff_pkg.get('ecosystem'):
                    continue
                severity_raw = affected.get('database_specific', {}).get('severity')
                break

    return _resolve_severity(severity_raw)


# Tools parsing functions
# An old Sourcegraph token is 40 hexadecimal digits: so is any git commit, and nothing tells them apart
_COMMIT_LIKE = re.compile(r"[0-9a-fA-F]{40}")


def _secret_kind(rule_id: str, secret: str) -> str:
    """The rule to name in the title. The key of a provider counts even in tests, so it has to be one."""
    if rule_id == "sourcegraph-access-token" and _COMMIT_LIKE.fullmatch(secret):
        return "generic-api-key"
    return rule_id


def parse_secrets_tool_output(output, metadata, root=None):
    """
    Parses the output of a secrets tool and formats it as a set of findings.

    Args:
        output: A list of dictionaries containing secret findings.
        metadata: Metadata about the scan.
        root: Directory the reported paths are relative to (see get_scan_root).

    Returns:
        A list of dictionaries representing the unique findings.
    """
    results = []
    seen_finding_ids = set()
    for f in output:
        # Get fields safely - try different possible field names
        reported_path = f.get('File') or f.get('file') or f.get('file_path') or 'unknown'
        file_path = repository_path(reported_path, root)
        match_text = f.get('Match') or f.get('match') or f.get('secret') or 'unknown'
        rule_id = f.get('RuleID') or f.get('rule_id') or f.get('rule') or 'unknown'
        description = f.get('Description') or f.get('description') or 'No description available'
        secret_value = f.get('Secret') or f.get('secret') or f.get('match') or 'unknown'
        start_line = f.get('StartLine') or f.get('start_line') or f.get('line') or 0

        template = generate_finding_template(metadata)
        # CRITICAL: ID must be generated from the RAW secret to ensure deduplication works
        # and a dismissal never covers another secret found later in the same place
        ids = finding_ids([file_path, str(match_text), rule_id], [reported_path, str(match_text), rule_id])
        finding_id = ids['finding_id']

        # Redact secret for storage/display
        redacted_secret = redact_text(str(secret_value))

        # Check if the finding_id has already been processed
        if finding_id not in seen_finding_ids:
            result = {
                **ids,
                'title': f"Hard coded secret: {_secret_kind(rule_id, str(secret_value))}",
                'description': description,
                # Use redacted secret in mitigation advice
                'mitigation': f"Remove the secret ({redacted_secret}) from the code and rotate it",
                'severity': secrets_severity,
                'security_scope': 'Code',
                'scan_type': 'Secrets',
                'file_path': file_path,
                'line_number': start_line,
                'cwe': ['CWE-798'],
                'ignored': f.get('ignored'),
            }
            final_finding = {**template, **result}
            results.append(final_finding)
            seen_finding_ids.add(finding_id)  # Mark this finding_id as processed

    return results

_GHSA_DESCRIPTION_KEYS = ('impact', 'details', 'summary')
_GHSA_SKIP_KEYS = {
    'proof of concept', 'poc', 'reproduction',
    'timeline', 'patches', 'workarounds', 'references',
    'for more information', 'credit', 'credits',
    'remediation', 'suggested fix', 'fix',
}

_GHSA_HEADING = re.compile(r'^#{1,4}\s+(.+)$')
_GHSA_ANY_HEADING = re.compile(r'^#{1,4}\s+', re.MULTILINE)


def _parse_ghsa_sections(details: str) -> dict:
    """
    Parse ## / ### sections from a GHSA advisory details field.
    Returns dict of {section_title_lower: content} or {} if no sections found.
    """
    if not details or not _GHSA_ANY_HEADING.search(details):
        return {}

    sections = {}
    current_key = None
    current_lines = []

    for line in details.split('\n'):
        # Only lines starting with '#' can be headings: skip the regex for the rest.
        m = _GHSA_HEADING.match(line) if line.startswith('#') else None
        if m:
            if current_key is not None:
                sections[current_key] = '\n'.join(current_lines).strip()
            current_key = m.group(1).strip().lower()
            current_lines = []
        elif current_key is not None:
            current_lines.append(line)

    if current_key is not None:
        sections[current_key] = '\n'.join(current_lines).strip()

    return sections


def _build_description_from_sections(sections: dict, fallback: str, summary: str) -> str:
    """
    Build a clean description from parsed GHSA sections.
    Priority: impact → details → summary section → fallback details → summary field.
    Skips PoC, timeline, patches and other non-descriptive sections.
    """
    for key in _GHSA_DESCRIPTION_KEYS:
        content = sections.get(key, '').strip()
        if content:
            return content
    return fallback or summary or ''


def _dedup_vuln_details(vuln_details: list) -> list:
    """Deduplicate per-vuln entries by CVE ID, keeping the most severe entry per ID."""
    seen: dict = {}
    for vd in vuln_details:
        vid = vd['id']
        if vid not in seen or vd['_rank'] > seen[vid]['_rank']:
            seen[vid] = vd
    sorted_entries = sorted(seen.values(), key=lambda x: x['_rank'], reverse=True)
    return [{k: v for k, v in entry.items() if k != '_rank'} for entry in sorted_entries]


# Manifests where OSV-Scanner names the group of every dependency that is not of production
_MANIFESTS_WITH_GROUPS = ("package-lock.json", "npm-shrinkwrap.json", "composer.lock", "Pipfile.lock", "pom.xml")


def _tells_groups(manifest: str) -> bool:
    """Whether a dependency without groups in this manifest is of production, and not just unknown."""
    if os.path.basename(manifest) != "poetry.lock":
        return os.path.basename(manifest) in _MANIFESTS_WITH_GROUPS
    try:
        with open(manifest, encoding="utf-8") as lock:  # Poetry writes them since 2.0
            return any(line.startswith("groups = ") for line in lock)
    except (OSError, UnicodeDecodeError):
        return False


def _dependency_groups(packages, manifest: str) -> dict[tuple[str | None, str | None], list[str] | None]:
    """
    The groups of each (name, version) of a manifest: [] for production, None if it does not tell.
    A package that is there twice is of production if one of the two is.
    """
    unknown = [] if _tells_groups(manifest) else None
    groups: dict[tuple[str | None, str | None], list[str] | None] = {}
    for wrapper in packages:
        package = wrapper.get('package', {})
        key = (package.get('name'), package.get('version'))
        own = wrapper.get('dependency_groups') or unknown
        known = groups.get(key, own)
        groups[key] = sorted({*known, *own}) if known and own else unknown
    return groups


def parse_sca_tool_output(output, metadata, root=None):
    """
    Parses the output of OSV-Scanner, grouped by package. Each finding represents
    one vulnerable package and aggregates all its CVEs, CWEs, computes max severity
    and the unified fix version.
    """
    results = []
    seen_finding_ids = set()

    code_path = metadata.get('code_path', '')

    for result_item in output:
        reported_path = result_item.get('source', {}).get('path', 'unknown')
        previous_path = reported_path
        if code_path and reported_path and reported_path != 'unknown':
            rel = os.path.relpath(reported_path, code_path)
            if not rel.startswith('..'):
                previous_path = rel
        source_path = repository_path(reported_path, root) if root else previous_path

        dependency_groups = _dependency_groups(result_item.get('packages', []), reported_path)
        for pkg_wrapper in result_item.get('packages', []):
            pkg = pkg_wrapper.get('package', {})
            pkg_name = pkg.get('name', 'unknown')
            pkg_version = pkg.get('version', 'unknown')
            pkg_ecosystem = pkg.get('ecosystem')

            vulnerabilities = pkg_wrapper.get('vulnerabilities', [])
            if not vulnerabilities:
                continue

            cve_list = []
            cwe_set = set()
            max_severity = 'LOW'
            # Applicable fix per (deduplicated) vulnerability id; None = no known fix.
            fix_by_cve: dict[str, str | None] = {}
            vuln_descriptions = []
            vuln_details = []

            for vuln in vulnerabilities:
                vuln_id = vuln.get('id', 'unknown')
                aliases = vuln.get('aliases', [])

                cve = next((alias for alias in aliases if alias.startswith('CVE-')), vuln_id)
                if cve not in cve_list:
                    cve_list.append(cve)

                for cwe in vuln.get('database_specific', {}).get('cwe_ids', []):
                    cwe_set.add(cwe)

                severity = _extract_severity_for_vuln(vuln, pkg_name, pkg_ecosystem)
                if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(max_severity, 0):
                    max_severity = severity

                fixed = _applicable_fixed_version(vuln, pkg_name, pkg_ecosystem, pkg_version)
                # Aliased records (PYSEC + GHSA) count once; keep a fix if any of them has one.
                known = fix_by_cve.get(cve)
                if known is None or (fixed and compare_versions(fixed, known) == 1):
                    fix_by_cve[cve] = fixed

                summary = vuln.get('summary')
                details = vuln.get('details')

                sections = _parse_ghsa_sections(details)
                if sections:
                    desc = _build_description_from_sections(sections, details, summary)
                else:
                    desc = details or summary or f"Vulnerability {vuln_id} in {pkg_name}"
                vuln_descriptions.append((severity, desc))

                cvss = next(
                    (s['score'] for s in vuln.get('severity', []) if s.get('type') == 'CVSS_V3'),
                    next((s['score'] for s in vuln.get('severity', [])), None)
                )
                vuln_details.append({
                    'id': cve,
                    'severity': severity,
                    'summary': summary or f"Vulnerability {vuln_id} in {pkg_name}",
                    'fixed': fixed,
                    'cvss': cvss,
                    '_rank': SEVERITY_RANK.get(severity, 0),
                })

            # OSV already decided the package is vulnerable: never drop it here. The
            # package fix is the version that fixes every vulnerability that has a fix.
            fix_versions = [fix for fix in fix_by_cve.values() if fix]
            component_fix = max(fix_versions, key=_version_sort_key) if fix_versions else None

            ids = finding_ids([source_path, pkg_name, pkg_version], [previous_path, pkg_name, pkg_version])
            finding_id = ids['finding_id']

            if finding_id in seen_finding_ids:
                continue

            n_vulns = len(cve_list)
            noun = 'vulnerability' if n_vulns == 1 else 'vulnerabilities'
            exact = is_version(pkg_version)
            title = f"{pkg_name} {pkg_version} — {n_vulns} {noun if exact else f'possible {noun}, version not checked'}"

            vuln_descriptions_sorted = sorted(
                vuln_descriptions,
                key=lambda x: SEVERITY_RANK.get(x[0], 0),
                reverse=True
            )
            description = vuln_descriptions_sorted[0][1] if vuln_descriptions_sorted else f"Vulnerable package: {pkg_name}"

            unfixed_count = n_vulns - len(fix_versions)
            if component_fix:
                if unfixed_count > 0:
                    mitigation_text = (
                        f"Upgrade {pkg_name} to >= {component_fix} (Current: {pkg_version}). "
                        f"Note: {unfixed_count} of {n_vulns} vulnerabilities have no known fix."
                    )
                else:
                    mitigation_text = f"Upgrade {pkg_name} to >= {component_fix} (Current: {pkg_version}). Fixes all {n_vulns} vulnerabilities."
            else:
                mitigation_text = f"Update {pkg_name} to a non-vulnerable version. No known fix available for {n_vulns} vulnerabilities."

            if not exact:
                mitigation_text = (
                    f"Check which version of {pkg_name} is installed: '{pkg_version}' is not an exact version, "
                    f"so these vulnerabilities may not affect it. {mitigation_text}"
                )

            template = generate_finding_template(metadata)
            result = {
                **ids,
                'title': title,
                'description': description,
                'mitigation': mitigation_text,
                'severity': max_severity,
                'security_scope': 'Code',
                'scan_type': 'SCA',
                'file_path': source_path,
                'component_name': pkg_name,
                'component_version': pkg_version,
                'component_fix': component_fix,
                'dependency_groups': dependency_groups[pkg.get('name'), pkg.get('version')],
                'cwe': sorted(cwe_set),
                'cve': cve_list,
                'vuln_details': _dedup_vuln_details(vuln_details),
                'ignored': result_item.get('ignored'),
            }

            final_finding = {**template, **result}
            results.append(final_finding)
            seen_finding_ids.add(finding_id)

    return results

def parse_sast_tool_output(output, metadata, root=None):
    """
    Parses the output of a SAST tool (Opengrep) and formats it as a set of findings.
    
    Args:
        output: List of Opengrep result objects.
        metadata: Metadata about the scan.
        root: Directory the reported paths are relative to (see get_scan_root).
    """
    results = []
    seen_ids = set()
    occurrences = Counter()

    # Repeated code is told apart by its order in the file, and one match per line is kept:
    # neither may depend on the order of the report
    # The ones that the repository hides go last, so that they do not change the ids of the others
    for item in sorted(output, key=lambda item: (
        'ignored' in item, item.get('path', ''), item.get('start', {}).get('line', 0), item.get('extra', {}).get('lines', '')
    )):
        # Opengrep specific fields
        rule_id = item.get('check_id', 'unknown')
        reported_path = item.get('path', 'unknown')
        file_path = repository_path(reported_path, root)
        start_line = item.get('start', {}).get('line', 0)
        extra = item.get('extra', {})
        message = extra.get('message', 'No description available')
        severity_raw = extra.get('severity', 'UNKNOWN').upper()

        # Normalize Severity
        # Legacy Semgrep levels, plus the CVSS-style ones Opengrep also accepts
        severity_map = {
            'ERROR': 'HIGH',
            'CRITICAL': 'CRITICAL',
            'HIGH': 'HIGH',
            'WARNING': 'MEDIUM',
            'MEDIUM': 'MEDIUM',
            'INFO': 'LOW',
            'LOW': 'LOW',
        }
        severity = severity_map.get(severity_raw, 'MEDIUM') # Default to Medium if unknown
        fix = extra.get('fix', None)
        cwe_list = extra.get('metadata', {}).get('cwe', [])
        if isinstance(cwe_list, str): cwe_list = [cwe_list]  # noqa: E701

        # One finding per rule and line. The id does not use the line: moving code must not change it
        if (file_path, start_line, rule_id) not in seen_ids:
            code = _code_fingerprint(extra.get('lines', ''))
            occurrences[file_path, rule_id, code] += 1
            previous_path = item.get('previous_path', reported_path)
            previous_rule_id = item.get('previous_check_id', rule_id)
            ids = finding_ids(
                ['SAST', file_path, rule_id, code, str(occurrences[file_path, rule_id, code])],
                [previous_path, str(start_line), previous_rule_id],
            )
            template = generate_finding_template(metadata)
            result = {
                **ids,
                'title': item.get('title') or rule_id,
                'rule_id': rule_id,
                'description': message,
                'mitigation': f"Fix suggested: {fix}" if fix else item.get('mitigation') or "Follow the advice in the description.",
                'severity': severity,
                'security_scope': 'Code',
                'scan_type': 'SAST',
                'file_path': file_path,
                'line_number': start_line,
                'component_name': rule_id.split('.')[-1] if '.' in rule_id else rule_id, # Rough component
                'component_version': None,
                'component_fix': None,
                'cwe': cwe_list,
                'cve': None,
                'ignored': item.get('ignored'),
            }

            final_finding = {**template, **result}

            # Preserve reachability if already set by StructuralEngine
            if 'reachability' in item:
                 final_finding['reachability'] = item['reachability']
            if 'confidence' in item:
                 final_finding['confidence'] = item['confidence']
            if 'trace' in item:
                 final_finding['trace'] = item['trace']

            results.append(final_finding)
            seen_ids.add((file_path, start_line, rule_id))

    return results

def parse_iac_tool_output(output, metadata, root=None):
    """
    Parses the output of a KICS IaC scan and formats it as a set of findings.
    Args:
        output: A list of KICS query objects (from the 'queries' key).
        metadata: Metadata about the scan.
        root: Directory the reported paths are relative to (see get_scan_root).
    Returns:
        A list of dictionaries representing the unique findings.
    """
    results = []
    seen_findings = set()
    occurrences = Counter()

    for query in output:
        # Query level fields
        query_name = query.get('query_name', 'Unknown Query')
        query_id = query.get('query_id', 'unknown')
        severity_raw = query.get('severity', 'INFO').upper()
        description = query.get('description', 'No description available')
        query_category = query.get('category', 'IaC')

        # Map Severity
        severity_map = {
            'CRITICAL': 'CRITICAL',
            'HIGH': 'HIGH',
            'MEDIUM': 'MEDIUM',
            'LOW': 'LOW',
            'INFO': 'LOW',
            'TRACE': 'LOW'
        }
        severity = severity_map.get(severity_raw, 'LOW')

        # Iterate over files where this query matched
        # Same reason as in parse_sast_tool_output: KICS changes the order from run to run
        for f in sorted(query.get('files', []), key=lambda f: (
            'ignored' in f, f.get('file_name', ''), f.get('line', 0), f.get('search_key', ''), f.get('search_value', '')
        )):
            reported_path = f.get('file_name', 'unknown')
            file_path = repository_path(reported_path, root)
            line = f.get('line', 0)
            issue_type = f.get('issue_type', 'unknown')
            expected_value = f.get('expected_value', 'See documentation')
            actual_value = f.get('actual_value', 'unknown')  # noqa: F841

            # One finding per query and line. The id uses the place in the document, not the line
            if (file_path, query_id, line) not in seen_findings:
                place = f"{f.get('search_key', '')}\n{f.get('search_value', '')}"
                occurrences[file_path, query_id, place] += 1
                ids = finding_ids(
                    ['IaC', file_path, query_id, place, str(occurrences[file_path, query_id, place])],
                    [reported_path, query_id, str(line)],
                )
                template = generate_finding_template(metadata)

                result = {
                    **ids,
                    'title': query_name,
                    'description': f"{description}\nIssue Type: {issue_type}",
                    'mitigation': f"Expected: {expected_value}",
                    'severity': severity,
                    'security_scope': 'IaC',
                    'scan_type': 'IaC',
                    'file_path': file_path,
                    'line_number': line,
                    'component_name': query_category, # Use category as component name
                    'component_version': None,
                    'component_fix': None,
                    'cwe': None, # KICS usually doesn't provide CWE in JSON output directly easily mapping
                    'cve': None,
                    'ignored': f.get('ignored'),
                }

                results.append({**template, **result})
                seen_findings.add((file_path, query_id, line))

    return results
