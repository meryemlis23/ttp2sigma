"""Stage 1 - CTI text -> ATT&CK findings, with guardrails against hallucination."""

from __future__ import annotations

from .attack import TECHNIQUE_RE, AttackDB
from .llm import LLM
from .models import ExtractionResult, Finding
from .prompts import EXTRACT_SYSTEM, extract_prompt, extraction_schema
from .taxonomy import LOGSOURCES
from .text import chunk_text, grounding, normalize, observable_in_source


def _coerce(raw: dict, chunk: int) -> Finding:
    obs = raw.get("observables") or []
    if isinstance(obs, str):
        obs = [obs]
    return Finding(
        technique_id=str(raw.get("technique_id", "")).strip(),
        behaviour=str(raw.get("behaviour", "")).strip(),
        evidence=str(raw.get("evidence", "")).strip(),
        telemetry=str(raw.get("telemetry", "none")).strip(),
        observables=[str(o).strip() for o in obs if str(o).strip()],
        chunk=chunk,
    )


def check_finding(f: Finding, db: AttackDB, source_norm: str) -> Finding:
    """Apply the guardrails to one finding (mutates and returns it)."""
    # 1. The technique must exist and be current in ATT&CK.
    tech, reason = db.check(f.technique_id)
    f.technique_id = db.normalize(f.technique_id)
    if tech is not None:
        f.technique_name = tech.name
    if reason:
        f.status, f.reasons = "rejected", [reason]
        return f

    # 2. The evidence must really be in the report (verbatim or nearly).
    status, score = grounding(f.evidence, source_norm)
    f.grounding = status
    if status == "absent":
        f.status = "rejected"
        f.reasons = [f"preuve introuvable dans le texte (score {score}) : hallucination probable"]
        return f
    if status == "approx":
        f.notes.append(f"preuve retrouvée approximativement (score {score}), à relire")

    # 3. Keep only observables that appear in the report.
    kept = [o for o in f.observables if observable_in_source(o, source_norm)]
    dropped = [o for o in f.observables if o not in kept]
    if dropped:
        f.notes.append("observables absents du texte ignorés : " + ", ".join(dropped))
    f.observables = kept

    # 4. Platform sanity check (warning only).
    if tech and tech.platforms and "Windows" not in tech.platforms and f.telemetry != "none":
        f.notes.append(f"{f.technique_id} ne liste pas Windows parmi ses plateformes ATT&CK")

    # 5. Can we detect it with the supported telemetry?
    if f.telemetry not in LOGSOURCES:
        f.status = "no_telemetry"
        f.reasons = ["pas de télémétrie Sysmon Windows pour ce comportement (hors périmètre v1)"]
        return f

    f.status = "accepted"
    return f


def extract_findings(text: str, llm: LLM, db: AttackDB, chunk_chars: int = 3500) -> ExtractionResult:
    chunks = chunk_text(text, chunk_chars)
    source_norm = normalize(text)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    counters: dict[str, int] = {}

    for i, chunk in enumerate(chunks):
        resp = llm.complete_json(
            stage="extract", key=f"chunk-{i}", system=EXTRACT_SYSTEM,
            prompt=extract_prompt(chunk, i, len(chunks)), schema=extraction_schema(),
        )
        for raw in resp.get("findings", []) if isinstance(resp, dict) else []:
            if not isinstance(raw, dict):
                continue
            f = check_finding(_coerce(raw, i), db, source_norm)
            key = (f.technique_id, normalize(f.evidence))
            if key in seen:
                f.status, f.reasons = "duplicate", ["doublon (même technique, même preuve)"]
            seen.add(key)
            if f.status == "accepted":
                counters[f.technique_id] = counters.get(f.technique_id, 0) + 1
                f.uid = f"{f.technique_id}#{counters[f.technique_id]}"
            findings.append(f)

    explicit = sorted(set(TECHNIQUE_RE.findall(text)))
    extracted = {f.technique_id for f in findings if f.status in ("accepted", "no_telemetry")}
    missed = [t for t in explicit if t not in extracted]
    return ExtractionResult(findings=findings, chunks=len(chunks), explicit_ids=explicit, missed_explicit=missed)
