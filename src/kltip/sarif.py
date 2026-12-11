"""Convert TIP verdicts into SARIF 2.1.0 logs.

SARIF is produced only where the API returns verdicts about a target:
Threat Lookup (indicator zone and detections), Sandbox task parameters (analyzed file or
web address zone) and Digital Footprint Intelligence threat notifications.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal
from urllib.parse import quote

from kltip._version import __version__
from kltip.redaction import REDACTED, is_sensitive_key, redact

SARIF_VERSION: Final = "2.1.0"
SARIF_SCHEMA: Final = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI: Final = "https://github.com/seifreed/kltip"
ZONES_HELP_URI: Final = "https://tip.kaspersky.com/Help/Doc_data/en-US/AboutZones.htm"

type SarifLevel = Literal["none", "note", "warning", "error"]

ZONE_LEVELS: Final[dict[str, SarifLevel]] = {
    "Red": "error",
    "Orange": "warning",
    "Yellow": "warning",
    "Grey": "note",
    "Green": "none",
}
_ZONES: Final = {name.casefold(): name for name in ZONE_LEVELS}
ZONE_MEANINGS: Final[dict[str, str]] = {
    "Red": "dangerous",
    "Orange": "suspicious or not trusted",
    "Yellow": "adware or other potentially unwanted software",
    "Grey": "not categorized",
    "Green": "not dangerous",
}
TARGET_LABELS: Final[dict[str, str]] = {
    "hash": "Hash",
    "ip": "IP address",
    "domain": "Domain",
    "url": "URL",
    "file": "File",
}
MAX_NAMES_IN_MESSAGE: Final = 5
CLOSED_DFI_STATES: Final = frozenset({"resolved", "rejected"})
UNRATED_RISKS: Final = frozenset({"na", "n/a", "none", "unknown", ""})
MAX_REDACTION_DEPTH: Final = 100
DFI_PROPERTIES: Final = ("risk", "state", "recommendation", "tags", "date", "objects")


@dataclass(frozen=True, slots=True)
class Finding:
    """One SARIF result. ``artifact`` marks targets that are files rather than indicators."""

    rule_id: str
    rule_name: str
    level: SarifLevel
    message: str
    target: str
    target_kind: str
    artifact: bool = False
    help_uri: str | None = None
    markdown: str | None = None
    properties: dict[str, Any] = field(default_factory=dict)


def _zone_finding(
    target: str,
    target_kind: str,
    zone: Any,
    details: Sequence[str],
    properties: dict[str, Any],
    *,
    artifact: bool = False,
) -> Finding:
    zone_name = _ZONES.get(zone.casefold(), "Unknown") if isinstance(zone, str) else "Unknown"
    meaning = ZONE_MEANINGS.get(zone_name, "unknown verdict")
    label = TARGET_LABELS.get(target_kind, target_kind)
    # Redacted on its own: a value such as "?token=x" would otherwise mask the verdict after it.
    message = f"{label} {redact(target)} is in the {zone_name} zone ({meaning})"
    if details:
        message += ": " + "; ".join(details)
    return Finding(
        rule_id=f"KLTIP-ZONE-{zone_name.upper()}",
        rule_name=f"{zone_name}Zone",
        level=ZONE_LEVELS.get(zone_name, "note"),
        message=message + ".",
        target=target,
        target_kind=target_kind,
        artifact=artifact,
        help_uri=ZONES_HELP_URI,
        properties={
            "zone": zone_name,
            **({"reportedZone": str(zone)[:100]} if zone and zone_name == "Unknown" else {}),
            **{k: v for k, v in properties.items() if v},
        },
    )


def _summarize(names: Sequence[str]) -> str:
    shown = ", ".join(names[:MAX_NAMES_IN_MESSAGE])
    hidden = len(names) - MAX_NAMES_IN_MESSAGE
    return f"{shown} and {hidden} more" if hidden > 0 else shown


def _general_info(result: Mapping[str, Any]) -> Mapping[str, Any]:
    for key, value in result.items():
        if key.endswith("GeneralInfo") and isinstance(value, Mapping):
            return value
    return {}


def _text(*candidates: Any) -> str:
    """First non-empty value as text; ``unknown`` rather than a fabricated ``"None"``."""
    return next((str(value) for value in candidates if value), "unknown")


def _list(value: Any) -> list[Any]:
    """API arrays as lists; anything else (missing or malformed) contributes nothing."""
    return value if isinstance(value, list) else []


def _category_names(categories: Any) -> list[str]:
    return [
        str(c.get("Name")) for c in _list(categories) if isinstance(c, Mapping) and c.get("Name")
    ]


def lookup_finding(kind: str, indicator: str, result: Mapping[str, Any]) -> Finding:
    """Build a finding from a Threat Lookup or zone lookup response."""
    detections = list(
        dict.fromkeys(
            str(item["DetectionName"])
            for item in _list(result.get("DetectionsInfo"))
            if isinstance(item, Mapping) and item.get("DetectionName")
        )
    )
    general = _general_info(result)
    categories = _category_names(general.get("Categories") or result.get("Categories"))
    details = ["detected as " + _summarize(detections)] if detections else []
    details += _context_details(categories, general.get("HasApt"))
    return _zone_finding(
        indicator,
        kind,
        result.get("Zone"),
        details,
        {"detections": detections, "categories": categories, "hasApt": general.get("HasApt")},
    )


def _task_finding(task: Mapping[str, Any]) -> Finding:
    """Build a finding from Sandbox task parameters (file or web address tasks)."""
    common = {"taskId": task.get("id"), "taskStatus": task.get("status")}
    file_info = task.get("file")
    if isinstance(file_info, Mapping):
        original = task.get("original_file")
        original = original if isinstance(original, Mapping) else {}
        target = _text(file_info.get("name"), original.get("name"), task.get("id"))
        hashes = {k: file_info.get(k) or original.get(k) for k in ("md5", "sha1", "sha256")}
        return _zone_finding(
            target,
            "file",
            file_info.get("zone"),
            _status_details(file_info),
            {**common, **hashes, "status": file_info.get("status")},
            artifact=True,
        )
    url_info = task.get("url")
    url_info = url_info if isinstance(url_info, Mapping) else {}
    return _zone_finding(
        _text(url_info.get("link"), task.get("id")),
        "url",
        url_info.get("zone"),
        _status_details(url_info),
        {**common, "status": url_info.get("status")},
    )


def _status_details(info: Mapping[str, Any]) -> list[str]:
    details = [f"verdict: {info['status']}"] if info.get("status") else []
    return details + _context_details(_category_names(info.get("categories")), info.get("has_apt"))


def _context_details(categories: Sequence[str], has_apt: Any) -> list[str]:
    """Message details shared by every verdict: categories and APT relation."""
    details = ["categories: " + ", ".join(categories)] if categories else []
    return details + (["related to APT reports"] if has_apt else [])


def _dfi_level(risk: Any, state: Any) -> SarifLevel:
    """Map a DFI risk to a SARIF level; closed notifications are informational."""
    if str(state or "").lower() in CLOSED_DFI_STATES:
        return "none"
    normalized = str(risk or "").lower()
    if any(word in normalized for word in ("critical", "high")):
        return "error"
    if any(word in normalized for word in ("low", "info")) or normalized in UNRATED_RISKS:
        return "note"
    return "warning"


def _rule_slug(category: str) -> str:
    """Upper-kebab rule slug.

    ``compromisedAccount`` -> ``COMPROMISED-ACCOUNT``;
    ``third-partyLeaks`` -> ``THIRD-PARTY-LEAKS``.
    """
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", category)
    return re.sub(r"[^A-Z0-9]+", "-", words.upper()).strip("-") or "UNCATEGORIZED"


def _summary_line(markdown: str) -> str:
    """First non-empty line of a Markdown text, without heading markers."""
    for line in markdown.splitlines():
        text = line.strip().lstrip("#").strip()
        if text:
            return text
    return ""


def task_findings(task: Any) -> list[Finding]:
    """SARIF findings of a Sandbox task response: one finding, or none for non-JSON responses."""
    return [_task_finding(task)] if isinstance(task, Mapping) else []


def dfi_findings(response: Any) -> list[Finding]:
    """Build findings from a Digital Footprint Intelligence threat notification list.

    Responses or items that are not JSON objects carry no verdict and are skipped.
    """
    data = response.get("return_data") if isinstance(response, Mapping) else None
    threats = data.get("publications") if isinstance(data, Mapping) else None
    return [_dfi_finding(threat) for threat in _list(threats) if isinstance(threat, Mapping)]


def _dfi_finding(threat: Mapping[str, Any]) -> Finding:
    category = str(threat.get("category") or "uncategorized")
    description = str(threat.get("desc") or "").strip()
    message = _text(threat.get("name"), threat.get("id"))
    if summary := _summary_line(description):
        message += f" — {summary}"  # not ": ", which redaction reads as "key: value"
    return Finding(
        rule_id=f"KLTIP-DFI-{_rule_slug(category)}",
        rule_name=category,
        level=_dfi_level(threat.get("risk"), threat.get("state")),
        message=message,
        markdown=description or None,
        target=_text(threat.get("id")),
        target_kind="dfi-threat",
        properties={k: threat.get(k) for k in DFI_PROPERTIES if threat.get(k)},
    )


def _message(finding: Finding) -> dict[str, str]:
    message = {"text": finding.message}
    if finding.markdown:
        message["markdown"] = finding.markdown
    return message


def _location(finding: Finding, target: str) -> dict[str, Any]:
    if finding.artifact:
        uri = quote(target, safe="", errors="backslashreplace")
        return {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    return {"logicalLocations": [{"name": target, "kind": finding.target_kind}]}


def _rule(finding: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.rule_name,
        "shortDescription": {"text": finding.rule_name},
        "defaultConfiguration": {"level": finding.level},
    }
    if finding.help_uri:
        rule["helpUri"] = finding.help_uri
    return rule


def to_sarif(findings: Iterable[Finding], errors: Sequence[str] = ()) -> dict[str, Any]:
    """Assemble a SARIF 2.1.0 log. ``errors`` become tool execution notifications.

    SARIF logs are made to be shared, so every string in the finished log is redacted:
    messages, targets, rule names and properties copied from API data alike.
    """
    findings = list(findings)
    rules: dict[str, dict[str, Any]] = {}
    for finding in findings:
        rules.setdefault(finding.rule_id, _rule(finding))
    rule_index = {rule_id: index for index, rule_id in enumerate(rules)}
    results = [_result(finding, rule_index[finding.rule_id]) for finding in findings]
    log = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [_run(list(rules.values()), results, errors)],
    }
    redacted: dict[str, Any] = _redact_strings(log, depth=0)
    return redacted


def _redact_strings(value: Any, depth: int) -> Any:
    """Redact every string in a JSON-like tree; API data nested absurdly deep is cut off."""
    if depth > MAX_REDACTION_DEPTH:
        return "[truncated]"
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, Mapping):
        return {
            str(key): REDACTED if is_sensitive_key(str(key)) else _redact_strings(item, depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [_redact_strings(item, depth + 1) for item in value]
    return value


def _result(finding: Finding, rule_index: int) -> dict[str, Any]:
    target = redact(finding.target)  # before percent-encoding it into an artifact URI
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": finding.level,
        "message": _message(finding),
        "locations": [_location(finding, target)],
        "partialFingerprints": {"kltipTarget/v1": f"{finding.target_kind}:{target}"},
        "properties": finding.properties,
    }


def _run(
    rules: list[dict[str, Any]], results: list[dict[str, Any]], errors: Sequence[str]
) -> dict[str, Any]:
    driver = {
        "name": "kltip",
        "version": __version__,
        "informationUri": INFORMATION_URI,
        "rules": rules,
    }
    invocation = {
        "executionSuccessful": not errors,
        "toolExecutionNotifications": [
            {"level": "error", "message": {"text": error}} for error in errors
        ],
    }
    return {"tool": {"driver": driver}, "invocations": [invocation], "results": results}
