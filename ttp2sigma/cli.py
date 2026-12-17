"""Command line: ``ttp2sigma run | check | doctor | attack-update``."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

import yaml

from . import __version__
from .attack import default_db, update_from_network
from .llm import CachedLLM, FakeLLM, LLMError, OllamaLLM
from .pipeline import ALL_BACKENDS, RunConfig, run, write_outputs

DEFAULTS = {
    "ollama_url": "http://localhost:11434",
    "model": "mistral",
    "num_ctx": 8192,
    "timeout": 600,
    "max_attempts": 3,
    "chunk_chars": 3500,
    "backends": list(ALL_BACKENDS),
    "wazuh_first_id": 100500,
}


def _load_config(path: str | None) -> dict:
    cfg = dict(DEFAULTS)
    if path:
        cfg.update(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})
    return cfg


def _build_llm(args, cfg):
    if args.fake:
        return FakeLLM.from_file(args.fake)
    if args.replay:
        return CachedLLM(None, args.replay, replay_only=True, model_tag=f"ollama:{cfg['model']}")
    llm = OllamaLLM(cfg["ollama_url"], cfg["model"], num_ctx=cfg["num_ctx"], timeout=cfg["timeout"])
    llm.check()
    if args.cache:
        return CachedLLM(llm, args.cache, model_tag=llm.name)
    return llm


def cmd_run(args) -> int:
    from .text import read_source

    cfg = _load_config(args.config)
    if args.model:
        cfg["model"] = args.model
    if args.ollama_url:
        cfg["ollama_url"] = args.ollama_url
    if args.backends:
        cfg["backends"] = [b.strip() for b in args.backends.split(",") if b.strip()]
    unknown = set(cfg["backends"]) - set(ALL_BACKENDS)
    if unknown:
        print(f"backend inconnu : {', '.join(unknown)} (choix : {', '.join(ALL_BACKENDS)})", file=sys.stderr)
        return 2
    text = read_source(args.source)
    try:
        llm = _build_llm(args, cfg)
    except LLMError as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return 1
    rc = RunConfig(backends=tuple(cfg["backends"]), max_attempts=int(cfg["max_attempts"]),
                   chunk_chars=int(cfg["chunk_chars"]), wazuh_first_id=int(cfg["wazuh_first_id"]),
                   references=args.ref or [])
    today = dt.date.fromisoformat(args.date) if args.date else None
    try:
        result = run(text, llm, rc, today=today, progress=lambda m: print(m, file=sys.stderr))
    except LLMError as e:
        print(f"Erreur LLM : {e}", file=sys.stderr)
        return 1
    out_dir = Path(args.out or f"out/{dt.datetime.now():%Y%m%d-%H%M%S}")
    write_outputs(result, out_dir)
    valid = sum(rr.valid for rr in result.rules)
    print(f"\n{valid}/{len(result.rules)} règle(s) Sigma valide(s), {result.wazuh_rule_count} règle(s) Wazuh.")
    print(f"Rapport : {out_dir / 'report.md'}")
    return 0


def cmd_check(args) -> int:
    """Validate and convert existing Sigma rules (e.g. SigmaHQ rules) without the LLM."""
    from .convert import to_qradar, to_splunk, to_wazuh
    from .generate import pysigma_check

    status = 0
    next_id = args.first_id
    for path in args.rules:
        rule = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        errors, warnings = pysigma_check(rule)
        print(f"== {path} : {'OK' if not errors else 'ERREUR'}")
        for e in errors:
            print(f"   erreur : {e}")
        for w in warnings:
            print(f"   avertissement : {w}")
        if errors:
            status = 1
            continue
        for name, fn in (("splunk", to_splunk), ("qradar", to_qradar)):
            c = fn(rule)
            print(f"-- {name} : " + (c.output if c.ok else f"ÉCHEC {c.error}"))
        c, wrules = to_wazuh(rule, next_id)
        next_id += len(wrules)
        print("-- wazuh :\n" + (c.output if c.ok else f"ÉCHEC {c.error}"))
        for n in c.notes:
            print(f"   note : {n}")
    return status


def cmd_simulate(args) -> int:
    """Offline check of Wazuh rules against Sysmon events (before wazuh-logtest)."""
    import json

    from .convert.wazuh import match_event, parse_rules_xml, sysmon_group

    rules = parse_rules_xml(Path(args.rules_xml).read_text(encoding="utf-8"))
    by_id = {r.rule_id: r for r in rules}
    bad = 0
    lines = [ln for ln in Path(args.events).read_text(encoding="utf-8").splitlines() if ln.strip()]
    for i, line in enumerate(lines, start=1):
        event = json.loads(line)
        ev = event.get("data", event)  # accept a full Wazuh alert or the decoded fields
        group = sysmon_group(ev["win"]["system"]["eventID"])
        fired = match_event(rules, ev, group)
        techniques = sorted({m for rid in fired for m in by_id[rid].mitre})
        label = event.get("_comment", f"événement {i}")
        verdict = ""
        if "_expect" in event:
            ok = set(techniques) == set(event["_expect"])
            bad += not ok
            verdict = "[OK] " if ok else f"[!!] attendu {sorted(event['_expect'])} "
        shown = ", ".join(f"{rid} ({'/'.join(by_id[rid].mitre)})" for rid in fired) or "aucune règle"
        print(f"{verdict}{label} -> {shown}")
    print(f"\n{len(lines)} événement(s), {bad} écart(s) avec _expect.")
    print("Rappel : Wazuh n'émet qu'une alerte par événement (une seule règle gagne, éventuellement une "
          "règle native) ; simulate liste toutes les règles candidates. Validation finale : en lab (LAB_SETUP.md).")
    return 1 if bad else 0


def cmd_doctor(args) -> int:
    import importlib.metadata as md

    cfg = _load_config(args.config)
    ok = True
    for pkg in ("pySigma", "pySigma-backend-splunk", "pySigma-backend-QRadar-AQL", "pySigma-pipeline-sysmon", "pyparsing"):
        try:
            print(f"[ok] {pkg} {md.version(pkg)}")
        except md.PackageNotFoundError:
            print(f"[!!] {pkg} manquant")
            ok = False
    try:
        if md.version("pyparsing").startswith("3.3"):
            print("[!!] pyparsing 3.3 casse les conditions 'and not' de pySigma 0.11 : pip install 'pyparsing<3.3'")
            ok = False
    except md.PackageNotFoundError:
        pass
    print(f"[ok] ATT&CK Enterprise v{default_db().version} ({len(default_db())} techniques)")
    try:
        OllamaLLM(cfg["ollama_url"], args.model or cfg["model"]).check()
        print(f"[ok] Ollama {cfg['ollama_url']} avec le modèle {args.model or cfg['model']}")
    except LLMError as e:
        print(f"[!!] {e}")
        ok = False
    return 0 if ok else 1


def cmd_attack_update(args) -> int:
    version, n = update_from_network()
    print(f"ATT&CK Enterprise v{version} : {n} techniques enregistrées")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ttp2sigma", description="CTI (texte) -> ATT&CK -> Sigma -> SPL / AQL / Wazuh")
    p.add_argument("--version", action="version", version=f"ttp2sigma {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="analyser un texte CTI et générer les règles")
    r.add_argument("source", help="fichier texte, ou - pour lire le texte collé sur l'entrée standard")
    r.add_argument("-o", "--out", help="dossier de sortie (défaut : out/AAAAMMJJ-HHMMSS)")
    r.add_argument("-c", "--config", help="fichier YAML de configuration")
    r.add_argument("--model", help="modèle Ollama (défaut : mistral)")
    r.add_argument("--ollama-url")
    r.add_argument("--backends", help="liste séparée par des virgules : splunk,qradar,wazuh")
    r.add_argument("--ref", action="append", help="URL de référence à mettre dans les règles (répétable)")
    r.add_argument("--date", help="date des règles AAAA-MM-JJ (défaut : aujourd'hui)")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--cache", help="enregistrer les réponses du LLM dans ce dossier")
    g.add_argument("--replay", help="rejouer une session enregistrée (aucun appel à Ollama)")
    g.add_argument("--fake", help="réponses scriptées (démo / tests), ex. examples/demo_llm_responses.json")
    r.set_defaults(func=cmd_run)

    c = sub.add_parser("check", help="valider et convertir des règles Sigma existantes (sans LLM)")
    c.add_argument("rules", nargs="+")
    c.add_argument("--first-id", type=int, default=100900)
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("simulate", help="tester hors ligne des règles Wazuh sur des événements Sysmon (JSONL)")
    s.add_argument("rules_xml")
    s.add_argument("events")
    s.set_defaults(func=cmd_simulate)

    d = sub.add_parser("doctor", help="vérifier l'installation (paquets, ATT&CK, Ollama)")
    d.add_argument("-c", "--config")
    d.add_argument("--model")
    d.set_defaults(func=cmd_doctor)

    a = sub.add_parser("attack-update", help="mettre à jour la table ATT&CK depuis GitHub (MITRE)")
    a.set_defaults(func=cmd_attack_update)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
