"""Orchestration: text -> findings -> Sigma -> SPL / AQL / Wazuh, and output files."""

from __future__ import annotations

import datetime as dt
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .attack import AttackDB, default_db
from .convert import to_qradar, to_splunk, to_wazuh
from .convert.wazuh import DEFAULT_LEVELS, check_xml, wrap_file
from .extract import extract_findings
from .generate import generate_rule
from .llm import LLM
from .models import ExtractionResult, RuleResult
from .text import normalize

ALL_BACKENDS = ("splunk", "qradar", "wazuh")


@dataclass
class RunConfig:
    backends: tuple[str, ...] = ALL_BACKENDS
    max_attempts: int = 3
    chunk_chars: int = 3500
    wazuh_first_id: int = 100500
    wazuh_levels: dict = field(default_factory=lambda: dict(DEFAULT_LEVELS))
    references: list[str] = field(default_factory=list)


@dataclass
class RunResult:
    source_text: str
    extraction: ExtractionResult
    rules: list[RuleResult]
    llm_name: str
    attack_version: str
    started: str
    duration_s: float
    wazuh_xml: str = ""
    wazuh_rule_count: int = 0


def _slug(s: str, n: int = 50) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", normalize(s)).strip("_")
    return s[:n].rstrip("_") or "rule"


def run(text: str, llm: LLM, cfg: RunConfig | None = None, db: AttackDB | None = None,
        today: dt.date | None = None, progress=None) -> RunResult:
    cfg = cfg or RunConfig()
    db = db or default_db()
    say = progress or (lambda msg: None)
    t0 = time.time()
    started = dt.datetime.now().isoformat(timespec="seconds")
    source_norm = normalize(text)

    say("Extraction des techniques ATT&CK…")
    extraction = extract_findings(text, llm, db, cfg.chunk_chars)
    accepted = extraction.accepted
    say(f"  {len(extraction.findings)} comportement(s) proposé(s), {len(accepted)} accepté(s)")

    author = f"TTP2Sigma ({getattr(llm, 'name', 'llm')}) - generated, analyst review required"
    rules: list[RuleResult] = []
    used_names: set[str] = set()
    next_id = cfg.wazuh_first_id
    wazuh_chunks: list[str] = []
    for f in accepted:
        say(f"Génération Sigma : {f.technique_id} {f.technique_name}")
        rr = generate_rule(f, llm, db, source_norm, author=author, max_attempts=cfg.max_attempts,
                           references=cfg.references, today=today)
        if rr.sigma:
            base = f"{f.technique_id.lower().replace('.', '_')}_{_slug(rr.sigma['title'])}"
            name, k = base, 2
            while name in used_names:
                name, k = f"{base}_{k}", k + 1
            used_names.add(name)
            rr.filename = name
        if rr.valid:
            if "splunk" in cfg.backends:
                rr.conversions["splunk"] = to_splunk(rr.sigma)
            if "qradar" in cfg.backends:
                rr.conversions["qradar"] = to_qradar(rr.sigma)
            if "wazuh" in cfg.backends:
                res, wrules = to_wazuh(rr.sigma, next_id, cfg.wazuh_levels)
                rr.conversions["wazuh"] = res
                if res.ok:
                    next_id += len(wrules)
                    wazuh_chunks.append(res.output)
        status = "valide" if rr.valid else "invalide"
        say(f"  -> {status} après {rr.attempts} tentative(s)")
        rules.append(rr)

    wazuh_xml = ""
    if wazuh_chunks:
        wazuh_xml = wrap_file(wazuh_chunks, header=(
            "TTP2Sigma - règles générées automatiquement (status: experimental).\n"
            "À relire et tester en lab (événements Sysmon réels) avant toute mise en production.\n"
            f"Plage d'ID : {cfg.wazuh_first_id}-{next_id - 1}"))
        check_xml(wazuh_xml)
    return RunResult(
        source_text=text, extraction=extraction, rules=rules, llm_name=getattr(llm, "name", "llm"),
        attack_version=db.version, started=started, duration_s=round(time.time() - t0, 1),
        wazuh_xml=wazuh_xml, wazuh_rule_count=next_id - cfg.wazuh_first_id,
    )


def write_outputs(result: RunResult, out_dir: str | Path) -> Path:
    from .report import render_report

    out = Path(out_dir)
    for sub in ("sigma", "splunk", "qradar", "wazuh", "rejected"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    (out / "source.txt").write_text(result.source_text, encoding="utf-8")
    for rr in result.rules:
        if not rr.sigma:
            continue
        target = out / ("sigma" if rr.valid else "rejected")
        (target / f"{rr.filename}.yml").write_text(rr.yaml_text, encoding="utf-8")
        for backend, ext in (("splunk", "spl"), ("qradar", "aql")):
            conv = rr.conversions.get(backend)
            if conv and conv.ok:
                (out / backend / f"{rr.filename}.{ext}").write_text(conv.output + "\n", encoding="utf-8")
    if result.wazuh_xml:
        (out / "wazuh" / "ttp2sigma_rules.xml").write_text(result.wazuh_xml, encoding="utf-8")
    (out / "report.md").write_text(render_report(result), encoding="utf-8")
    (out / "run.json").write_text(json.dumps(_run_json(result), ensure_ascii=False, indent=1), encoding="utf-8")
    return out


def _run_json(result: RunResult) -> dict:
    return {
        "started": result.started,
        "duration_s": result.duration_s,
        "llm": result.llm_name,
        "attack_version": result.attack_version,
        "chunks": result.extraction.chunks,
        "explicit_ids": result.extraction.explicit_ids,
        "missed_explicit": result.extraction.missed_explicit,
        "findings": [f.to_dict() for f in result.extraction.findings],
        "rules": [
            {
                "uid": rr.finding.uid,
                "technique_id": rr.finding.technique_id,
                "file": rr.filename,
                "valid": rr.valid,
                "attempts": rr.attempts,
                "attempt_errors": rr.attempt_log,
                "errors": rr.errors,
                "warnings": rr.warnings,
                "conversions": {k: asdict(v) for k, v in rr.conversions.items()},
            }
            for rr in result.rules
        ],
        "wazuh_rule_count": result.wazuh_rule_count,
    }
