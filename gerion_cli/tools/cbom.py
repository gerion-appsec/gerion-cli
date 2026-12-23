"""
Cryptographic inventory (CBOM) tool integration.

gerion-cbom is AGPL-3.0: it runs as a separate program and must never be imported.
"""
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

from gerion_cli.tools._runner import ToolError, run_tool

TOOL = "gerion-cbom"
POLICY_PROFILE = "nist-ir-8547"


PROPERTY_PREFIX = "gerion:cbom:"


class Cbom(NamedTuple):
    inventory: dict[str, Any]
    """What was found, in Gerion's own model: the one that the platform reads."""
    document: dict[str, Any]
    """The CycloneDX document of gerion-cbom, as it wrote it."""


def cbom_tool_installed() -> bool:
    return shutil.which(TOOL) is not None


def run_cbom_tool(code_path: str, timeout: int = 180, name: str | None = None) -> Cbom:
    """
    Run gerion-cbom, which finds the cryptography, and then its policy. Raises ToolError on failure.

    Args:
        name: Name of the application in the document; by default, the scanned directory.
    """
    # Absolute: gerion-cbom clones an argument that looks like a URL
    target = os.path.abspath(code_path)
    options = [f"--name={name}"] if name else []
    document = run_tool(TOOL, lambda report: [TOOL, "scan", target, "-q", "-o", report, *options], timeout=timeout)
    if not isinstance(document, dict):
        raise ToolError("gerion-cbom wrote an unexpected document (expected a CycloneDX object).")

    with tempfile.TemporaryDirectory(prefix="gerion-") as directory:
        cbom_path = Path(directory) / "cbom.json"
        cbom_path.write_text(json.dumps(document), encoding="utf-8")
        # Exit code 4: the policy denies at least one asset
        report = run_tool(
            TOOL,
            lambda report: [TOOL, "check", str(cbom_path), "-p", POLICY_PROFILE, "-f", "json", "-o", report],
            timeout=timeout,
            ok_exit_codes=(0, 4),
        )
    if not isinstance(report, dict):
        raise ToolError("gerion-cbom wrote an unexpected policy report.")
    return Cbom(parse_cbom_tool_output(document, report), document)


def parse_cbom_tool_output(document: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """
    Translate a CBOM and the verdicts on it to Gerion's model.

    Only this function knows the format of gerion-cbom. It copies no source text: not
    `additionalContext`, the field that quotes it. Raises ToolError if the format is not the expected one.
    """
    try:
        properties = [
            (entry["name"].removeprefix(PROPERTY_PREFIX), entry["value"])
            for entry in document["metadata"]["properties"] if entry["name"].startswith(PROPERTY_PREFIX)
        ]
        values = dict(properties)
        [tool] = [entry for entry in document["metadata"]["tools"]["components"] if entry["name"] == TOOL]
        components = {
            component["bom-ref"]: component for component in document.get("components", [])
            if "cryptoProperties" in component
        }
        verdicts = {verdict["bom-ref"]: verdict for verdict in report["verdicts"]}
        if not verdicts.keys() <= components.keys():
            raise ValueError("verdicts on assets that are not in the document")
        return {
            "tool_version": tool["version"],
            "profile": report["policy"]["profile"],
            "policy_sha256": report["policy"]["sha256"],
            "files_scanned": int(values["files-scanned"]),
            "files_failed": int(values["files-failed"]),
            "walk_errors": int(values["walk-errors"]),
            "jwt_warnings": [
                {"kind": name.removeprefix("jws-"), "location": value}
                for name, value in properties if name in ("jws-none", "jws-unverified")
            ],
            "assets": [
                _asset(component, verdicts.get(ref, {}), components) for ref, component in components.items()
            ],
        }
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        raise ToolError(f"gerion-cbom wrote an unexpected document ({type(e).__name__}: {e}).") from e


def _asset(component: dict[str, Any], verdict: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    crypto = component["cryptoProperties"]
    details = crypto.get("relatedCryptoMaterialProperties") or crypto.get("protocolProperties") or {}
    return {
        "ref": component["bom-ref"],
        "name": component["name"],
        "asset_type": crypto["assetType"],
        "primitive": crypto.get("algorithmProperties", {}).get("primitive") or details.get("type"),
        # The policy says nothing about the assets that it does not judge
        "verdict": verdict.get("result", "na"),
        "reason": verdict.get("reason"),
        "deadline": verdict.get("deadline"),
        "algorithms": _algorithms(crypto, components),
        "occurrences": [
            {key: occurrence.get(key) for key in ("location", "line", "symbol")}
            for occurrence in component.get("evidence", {}).get("occurrences", [])
        ],
    }


def _algorithms(crypto: dict[str, Any], components: dict[str, Any]) -> list[str]:
    """The algorithms of a key, or those of a certificate and of its public key."""
    refs = {crypto.get("relatedCryptoMaterialProperties", {}).get("algorithmRef")}
    certificate = crypto.get("certificateProperties")
    if certificate:
        related = {asset["type"]: asset["ref"] for asset in certificate.get("relatedCryptographicAssets", [])}
        refs |= {certificate.get("signatureAlgorithmRef"), related.get("algorithm")}
        key = components.get(certificate.get("subjectPublicKeyRef") or related.get("publicKey"))
        if key:
            refs.add(key["cryptoProperties"].get("relatedCryptoMaterialProperties", {}).get("algorithmRef"))
    return sorted(ref for ref in refs if ref in components)
