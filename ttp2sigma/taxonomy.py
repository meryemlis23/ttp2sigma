"""Supported telemetry (v1 = Windows + Sysmon).

One entry per Sigma logsource category. ``fields`` is the allowlist given to the
LLM and checked by the linter. ``wazuh_groups`` are the parent groups defined in
Wazuh's ruleset (0595-win-sysmon_rules.xml, checked against v4.14.9).
"""

from __future__ import annotations

PRODUCT = "windows"

LOGSOURCES: dict[str, dict] = {
    "process_creation": {
        "sysmon_event_id": 1,
        "wazuh_groups": ["sysmon_event1"],
        "fields": [
            "Image", "OriginalFileName", "CommandLine", "CurrentDirectory", "User",
            "IntegrityLevel", "Hashes", "ParentImage", "ParentCommandLine", "ParentUser",
            "Description", "Product", "Company", "FileVersion", "LogonId",
        ],
    },
    "network_connection": {
        "sysmon_event_id": 3,
        "wazuh_groups": ["sysmon_event3"],
        "fields": [
            "Image", "User", "Protocol", "Initiated", "SourceIp", "SourceHostname",
            "SourcePort", "DestinationIp", "DestinationHostname", "DestinationPort",
        ],
    },
    "image_load": {
        "sysmon_event_id": 7,
        "wazuh_groups": ["sysmon_event7"],
        "fields": [
            "Image", "ImageLoaded", "OriginalFileName", "Hashes", "Signed", "Signature",
            "SignatureStatus", "Description", "Product", "Company",
        ],
    },
    "create_remote_thread": {
        "sysmon_event_id": 8,
        "wazuh_groups": ["sysmon_event8"],
        "fields": ["SourceImage", "TargetImage", "StartAddress", "StartModule", "StartFunction"],
    },
    "process_access": {
        "sysmon_event_id": 10,
        "wazuh_groups": ["sysmon_event_10"],
        "fields": ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "SourceUser", "TargetUser"],
    },
    "file_event": {
        "sysmon_event_id": 11,
        "wazuh_groups": ["sysmon_event_11"],
        "fields": ["Image", "TargetFilename", "User"],
    },
    "registry_add": {
        "sysmon_event_id": 12,
        "wazuh_groups": ["sysmon_event_12"],
        "fields": ["Image", "TargetObject", "EventType", "User"],
    },
    "registry_delete": {
        "sysmon_event_id": 12,
        "wazuh_groups": ["sysmon_event_12"],
        "fields": ["Image", "TargetObject", "EventType", "User"],
    },
    "registry_set": {
        "sysmon_event_id": 13,
        "wazuh_groups": ["sysmon_event_13"],
        "fields": ["Image", "TargetObject", "Details", "EventType", "User"],
    },
    # Generic registry category: Sysmon 12/13/14 -> one Wazuh rule per group.
    "registry_event": {
        "sysmon_event_id": None,
        "wazuh_groups": ["sysmon_event_12", "sysmon_event_13", "sysmon_event_14"],
        "fields": ["Image", "TargetObject", "Details", "EventType", "NewName", "User"],
    },
    "dns_query": {
        "sysmon_event_id": 22,
        "wazuh_groups": ["sysmon_event_22"],
        "fields": ["Image", "QueryName", "QueryStatus", "QueryResults", "User"],
    },
}

# Categories offered to the LLM (registry_event is accepted on input but the
# specific registry_* categories are preferred for generation).
GENERATION_CATEGORIES = [c for c in LOGSOURCES if c != "registry_event"]

# Modifiers the generator may use. Others (cased, cidr, base64offset, gt, ...)
# are rejected by the linter: not portable to every backend (e.g. Splunk has no
# case-sensitive match) or not needed for v1.
ALLOWED_MODIFIERS = ["contains", "startswith", "endswith", "all", "windash", "re"]


def wazuh_field(sigma_field: str) -> str:
    """Sigma/Sysmon field -> Wazuh eventchannel field (first letter lowercased)."""
    return "win.eventdata." + sigma_field[:1].lower() + sigma_field[1:]
