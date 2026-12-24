"""
The generic passwords, tokens and secrets of KICS: it takes for one any value next to such a word.

In the files that deploy something they are worth a finding, even a default one. In the rest they are
nearly always a translation, the database of the tests or the name of a variable: to review by hand.
"""
import json
import os
import re
from pathlib import Path

_GENERIC = re.compile(r"^Passwords And Secrets - (Generic (Password|Secret|Token|Access Key)\b|Password in URL)")
_PIPELINE = re.compile(
    r"(^|/)(\.(github|gitlab|forgejo|gitea|circleci|ci|buildkite|woodpecker)/"
    r"|\.(gitlab-ci|travis|drone|cirrus|woodpecker)[\w.-]*\.ya?ml$|(azure|bitbucket)-pipelines[\w.-]*\.ya?ml$)"
)
_COMMENT = re.compile(r"^\s*(#|//|;)")
# What follows the name: a reference to a variable without a default, a placeholder or the call of a function
_NOT_A_VALUE = re.compile(r"""[=:]\s*["']?(\$(?!\{\w+:?-[^}])|\{\{|%[({]|<|(var|local|module|data|param(eter)?s?)\.|[\w.]+\()""")
# The keys that a JSON file has when it deploys something: CloudFormation, ARM, Kubernetes, Compose and Terraform
_DEPLOYMENT_KEYS = ({"Resources"}, {"resources", "$schema"}, {"apiVersion", "kind"}, {"services"}, {"resource"},
                    {"provider"}, {"variable"}, {"containerDefinitions"})
_MAX_BYTES = 5 * 1024 ** 2


def _deploys(text: str) -> bool:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return True  # Not known: it counts
    return isinstance(data, dict) and any(keys <= data.keys() for keys in _DEPLOYMENT_KEYS)


def is_for_review(query_name: str, path: str, relative_path: str, line: int) -> bool:
    if not _GENERIC.match(query_name):
        return False
    if _PIPELINE.search(relative_path.replace(os.sep, "/")):
        return True
    try:
        if os.path.getsize(path) > _MAX_BYTES:
            return False
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if path.lower().endswith(".json"):
        return not _deploys(text)
    lines = text.splitlines()
    code = lines[line - 1] if 0 < line <= len(lines) else ""
    return bool(_COMMENT.match(code) or _NOT_A_VALUE.search(code))
