"""Prompts and JSON schemas sent to the LLM.

Prompts are in English (better rule quality with Mistral 7B); behaviours are
asked in French for the analyst report. The source text can be FR or EN.
"""

from __future__ import annotations

import json

from .taxonomy import ALLOWED_MODIFIERS, GENERATION_CATEGORIES, LOGSOURCES

# ---------------------------------------------------------------- extraction

EXTRACT_SYSTEM = """You are a senior cyber threat intelligence analyst.
You read threat intelligence text and extract adversary BEHAVIOURS mapped to MITRE ATT&CK Enterprise techniques.

Rules:
1. Only report behaviours explicitly described in the text. Never infer steps that are not written.
2. "evidence" MUST be copied verbatim from the text (one sentence or clause, max 300 characters). Do not translate, summarise or fix it.
3. Use the most specific sub-technique ID the text supports (e.g. T1059.001), otherwise the parent technique (e.g. T1059).
4. "behaviour": one short sentence IN FRENCH describing what the attacker did.
5. "observables": exact strings copied from the text that help detection (process names, command-line fragments, file paths, registry keys, domains). Do not list IP addresses or hashes on their own.
6. "telemetry": the Windows Sysmon log category where this behaviour is visible, or "none" if it is not visible on a Windows endpoint (e-mail delivery, infrastructure, etc.).
7. If the text describes no behaviour, return {"findings": []}."""


def extract_prompt(chunk: str, index: int, total: int) -> str:
    return f"Threat intelligence text (part {index + 1}/{total}):\n<<<\n{chunk}\n>>>"


def extraction_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "technique_id": {"type": "string"},
                        "behaviour": {"type": "string"},
                        "evidence": {"type": "string"},
                        "telemetry": {"type": "string", "enum": GENERATION_CATEGORIES + ["none"]},
                        "observables": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["technique_id", "behaviour", "evidence", "telemetry", "observables"],
                },
            }
        },
        "required": ["findings"],
    }


# ---------------------------------------------------------------- generation

RULE_SYSTEM = """You are a detection engineer writing Sigma rules (Sigma specification v2) for Windows Sysmon telemetry.
You receive ONE adversary behaviour extracted from a CTI report, with verbatim evidence. Write ONE detection as JSON.

Rules:
- Detect the BEHAVIOUR, not the IOC: prefer command-line patterns, parent/child relations and tool names over hashes, IP addresses or random file names.
- Ground the rule in the evidence: at least one value must come from the evidence or the observables.
- Use only the allowed fields for the logsource. Field names are case-sensitive.
- Matching is case-insensitive. Modifiers: "contains", "startswith", "endswith"; add "all" when every value must be present; add "windash" for command-line flags that may start with - or /; use "re" only if unavoidable.
- For Image or ParentImage use "endswith" with a leading backslash, e.g. "\\\\rundll32.exe".
- Never use a value that is only a wildcard; avoid values shorter than 3 characters.
- Each selection is a list of items combined with AND; values inside one item are combined with OR (or AND with "all").
- Name detection blocks selection_* and exclusions filter_*.
- "condition" uses the block names with and / or / not / parentheses, or "1 of selection_*" / "all of selection_*".
- Avoid rules so broad that they fire on normal administration; list realistic false positives.
- Title and description in English; title under 70 characters."""


def rule_prompt(finding, technique_name: str) -> str:
    ls = LOGSOURCES[finding.telemetry]
    event = f" (Sysmon event {ls['sysmon_event_id']})" if ls["sysmon_event_id"] else ""
    return (
        f"Technique: {finding.technique_id} - {technique_name}\n"
        f"Behaviour (FR): {finding.behaviour}\n"
        f"Evidence (verbatim from the report): {finding.evidence}\n"
        f"Observables: {json.dumps(finding.observables, ensure_ascii=False)}\n"
        f"Logsource: product=windows, category={finding.telemetry}{event}\n"
        f"Allowed fields: {', '.join(ls['fields'])}"
    )


def repair_prompt(previous: dict, errors: list[str], finding, technique_name: str) -> str:
    bullet = "\n".join(f"- {e}" for e in errors)
    return (
        rule_prompt(finding, technique_name)
        + "\n\nYour previous answer has problems:\n"
        + bullet
        + "\n\nPrevious JSON:\n"
        + json.dumps(previous, ensure_ascii=False, indent=1)
        + "\n\nReturn the corrected, complete JSON object. Keep what was correct."
    )


def rule_schema(category: str) -> dict:
    item = {
        "type": "object",
        "properties": {
            "field": {"type": "string", "enum": LOGSOURCES[category]["fields"]},
            "modifiers": {"type": "array", "items": {"type": "string", "enum": ALLOWED_MODIFIERS}},
            "values": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        },
        "required": ["field", "modifiers", "values"],
    }
    return {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "description": {"type": "string"},
            "selections": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "items": {"type": "array", "minItems": 1, "items": item},
                    },
                    "required": ["name", "items"],
                },
            },
            "condition": {"type": "string"},
            "falsepositives": {"type": "array", "items": {"type": "string"}},
            "level": {"type": "string", "enum": ["informational", "low", "medium", "high", "critical"]},
        },
        "required": ["title", "description", "selections", "condition", "falsepositives", "level"],
    }
