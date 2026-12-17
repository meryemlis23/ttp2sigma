"""Analyst report (Markdown, French)."""

from __future__ import annotations

from .pipeline import RunResult

STATUS_FR = {
    "accepted": "✅ acceptée",
    "rejected": "⛔ rejetée",
    "no_telemetry": "➖ non détectable (v1)",
    "duplicate": "↺ doublon",
}


def _cell(s: str, n: int = 160) -> str:
    s = " ".join(str(s).split())
    if len(s) > n:
        s = s[: n - 1] + "…"
    return s.replace("|", "\\|")


def render_report(r: RunResult) -> str:
    ex = r.extraction
    f_all = ex.findings
    n_acc = sum(f.status == "accepted" for f in f_all)
    n_rej = sum(f.status == "rejected" for f in f_all)
    n_tel = sum(f.status == "no_telemetry" for f in f_all)
    n_dup = sum(f.status == "duplicate" for f in f_all)
    valid = [rr for rr in r.rules if rr.valid]
    repaired = [rr for rr in valid if rr.attempts > 1]

    def conv_count(b: str) -> str:
        ok = sum(1 for rr in valid if rr.conversions.get(b) and rr.conversions[b].ok)
        tried = sum(1 for rr in valid if b in rr.conversions)
        return f"{ok}/{tried}" if tried else "—"

    L: list[str] = []
    L += [
        "# Rapport TTP2Sigma",
        "",
        f"- Exécution : {r.started} ({r.duration_s} s)",
        f"- Modèle : `{r.llm_name}` · référentiel MITRE ATT&CK Enterprise v{r.attack_version}",
        f"- Texte analysé : {len(r.source_text)} caractères, {ex.chunks} morceau(x)",
        "",
        "> Toutes les règles sont générées par un LLM avec `status: experimental`. "
        "Elles doivent être relues et testées en lab avant toute mise en production.",
        "",
        "## Résumé",
        "",
        "| Étape | Résultat |",
        "|---|---|",
        f"| Comportements proposés par le LLM | {len(f_all)} |",
        f"| Acceptés après garde-fous | {n_acc} |",
        f"| Rejetés par les garde-fous | {n_rej} |",
        f"| Non détectables avec Sysmon (hors périmètre v1) | {n_tel} |",
        f"| Doublons | {n_dup} |",
        f"| Règles Sigma valides | {len(valid)}/{len(r.rules)} |",
        f"| Règles corrigées par la boucle de réparation | {len(repaired)} |",
        f"| Conversions SPL · AQL · Wazuh | {conv_count('splunk')} · {conv_count('qradar')} · {conv_count('wazuh')} |",
        f"| Règles Wazuh produites | {r.wazuh_rule_count} |",
        "",
        "## Techniques extraites",
        "",
        "| Technique | Comportement | Preuve dans le texte | Statut |",
        "|---|---|---|---|",
    ]
    for f in f_all:
        name = f" {f.technique_name}" if f.technique_name else ""
        status = STATUS_FR.get(f.status, f.status)
        if f.grounding == "approx":
            status += " (preuve approx.)"
        L.append(f"| {_cell(f.technique_id + name, 60)} | {_cell(f.behaviour)} | {_cell(f.evidence)} | {status} |")
    L.append("")

    issues = [f for f in f_all if f.status in ("rejected", "no_telemetry")]
    if issues or ex.missed_explicit:
        L += ["## Garde-fous : rejets et limites", ""]
        for f in issues:
            L.append(f"- **{f.technique_id}** : {'; '.join(f.reasons)}")
        if ex.missed_explicit:
            L.append("- Identifiants cités explicitement dans le texte mais non extraits : "
                     + ", ".join(ex.missed_explicit) + " (à vérifier manuellement)")
        L.append("")

    notes = [f for f in f_all if f.status == "accepted" and f.notes]
    if notes:
        L += ["## Remarques sur les extractions acceptées", ""]
        for f in notes:
            for n in f.notes:
                L.append(f"- {f.technique_id} : {n}")
        L.append("")

    L += ["## Règles", ""]
    for rr in r.rules:
        f = rr.finding
        title = rr.sigma["title"] if rr.sigma else "(pas de règle)"
        badge = "✅ valide" if rr.valid else "⛔ invalide"
        L += [
            f"### {f.technique_id} {f.technique_name} : {title}",
            "",
            f"- Statut : {badge} · tentatives : {rr.attempts}",
            f"- Comportement : {f.behaviour}",
            f"- Preuve : « {f.evidence} »",
        ]
        if rr.filename:
            folder = "sigma" if rr.valid else "rejected"
            L.append(f"- Fichier : `{folder}/{rr.filename}.yml`")
        for i, errs in enumerate(rr.attempt_log[:-1], start=1):
            if errs:
                L.append(f"- Tentative {i} refusée : " + "; ".join(errs))
        if rr.errors:
            L.append("- Erreurs restantes : " + "; ".join(rr.errors))
        for w in rr.warnings:
            L.append(f"- ⚠️ {w}")
        L.append("")
        if rr.yaml_text:
            L += ["```yaml", rr.yaml_text.rstrip(), "```", ""]
        for backend, lang, label in (("splunk", "spl", "Splunk SPL"), ("qradar", "sql", "QRadar AQL"),
                                     ("wazuh", "xml", "Wazuh")):
            conv = rr.conversions.get(backend)
            if not conv:
                continue
            if conv.ok:
                L += [f"**{label}**", "", f"```{lang}", conv.output.rstrip(), "```"]
                L += [f"- note : {n}" for n in conv.notes]
                L.append("")
            else:
                L += [f"**{label}** : ⛔ {conv.error}", ""]

    L += [
        "## À faire par l'analyste",
        "",
        "1. Relire chaque règle : logique, faux positifs, niveau.",
        "2. Wazuh : vérifier hors ligne avec `ttp2sigma simulate`, copier `wazuh/ttp2sigma_rules.xml` dans "
        "`/var/ossec/etc/rules/`, redémarrer le manager et contrôler `ossec.log` (voir LAB_SETUP.md).",
        "3. Rejouer le comportement en lab (Atomic Red Team ou commande équivalente) et vérifier l'alerte.",
        "4. Passer `status: experimental` à `status: test` seulement après ce test.",
        "",
    ]
    return "\n".join(L)
