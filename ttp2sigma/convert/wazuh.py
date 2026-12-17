"""Sigma -> Wazuh rules (no official pySigma backend exists for Wazuh).

Approach
--------
1. Parse the rule with pySigma (modifiers, wildcards and ``1 of selection_*``
   are resolved by pySigma itself).
2. Walk the condition tree and put it in disjunctive normal form (DNF):
   an OR of AND-blocks. Wazuh ANDs every ``<field>`` of a rule, so each
   AND-block becomes one Wazuh rule; the OR is expressed by emitting several
   rules with the same description.
3. Every constraint on one field becomes ONE PCRE2 regex. Several constraints on
   the same field (``contains|all``, exclusions) are combined with lookaheads,
   negations with negative lookaheads - so no duplicated ``<field>`` names.

Wazuh specifics handled
-----------------------
* Field names: ``win.eventdata.`` + Sysmon field with a lowercase first letter.
* Paths: Wazuh's eventchannel decoder stores backslashes doubled
  (``C:\\\\Windows\\\\...``). Each ``\\`` of a Sigma value becomes ``\\\\{1,2}``
  so the rule matches whether the value has one or two backslashes.
* ``<``, ``>``, ``&`` and ``"`` are written as ``\\x3c``-style escapes to keep the
  XML valid without relying on entities.
* Parent rule: ``<if_group>`` on the Sysmon groups of 0595-win-sysmon_rules.xml.

Known limits (reported, never silently dropped): keyword searches, ``cidr``,
``base64offset``, numeric comparisons, ``exists``/null values, non-Windows
logsources, conditions that expand to too many Wazuh rules. A negated constraint
on a field that is absent from the event does not match in Wazuh (it would in
Sigma).
"""

from __future__ import annotations

import itertools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from xml.sax.saxutils import escape

from ..taxonomy import LOGSOURCES, wazuh_field

DEFAULT_LEVELS = {"informational": 3, "low": 5, "medium": 8, "high": 11, "critical": 13}
_REGEX_SPECIAL = set(".^$*+?{}[]|()")
_XML_UNSAFE = {"<": r"\x3c", ">": r"\x3e", "&": r"\x26", '"': r"\x22"}
BACKSLASH = r"\\{1,2}"


class UnsupportedForWazuh(ValueError):
    pass


@dataclass(frozen=True)
class Lit:
    field: str
    alts: tuple[str, ...]
    neg: bool = False

    def negate(self) -> Lit:
        return Lit(self.field, self.alts, not self.neg)


@dataclass
class WazuhRule:
    rule_id: int
    level: int
    group: str
    fields: list[tuple[str, str]]  # (wazuh field, pcre2)
    description: str
    mitre: list[str]
    comment: str

    def to_xml(self) -> str:
        lines = [f"  <!-- {self.comment} -->",
                 f'  <rule id="{self.rule_id}" level="{self.level}">',
                 f"    <if_group>{self.group}</if_group>"]
        for name, rx in self.fields:
            lines.append(f'    <field name="{name}" type="pcre2">{rx}</field>')
        lines.append("    <options>no_full_log</options>")
        lines.append(f"    <description>{escape(self.description)}</description>")
        if self.mitre:
            lines.append("    <mitre>")
            lines += [f"      <id>{m}</id>" for m in self.mitre]
            lines.append("    </mitre>")
        lines.append("    <group>ttp2sigma,</group>")
        lines.append("  </rule>")
        return "\n".join(lines)


@dataclass
class WazuhConversion:
    rules: list[WazuhRule] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_xml(self) -> str:
        return "\n\n".join(r.to_xml() for r in self.rules)


# ------------------------------------------------------------ value -> regex

def _escape_literal(text: str) -> str:
    out = []
    for ch in text:
        if ch == "\\":
            out.append(BACKSLASH)
        elif ch in _XML_UNSAFE:
            out.append(_XML_UNSAFE[ch])
        elif ch in _REGEX_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _sigma_string_regex(s) -> str:
    from sigma.types import SpecialChars

    parts = list(s.s)
    if not parts:
        return "^$"
    if all(p is SpecialChars.WILDCARD_MULTI for p in parts):
        raise UnsupportedForWazuh("valeur composée uniquement de jokers")
    lead = parts[0] is SpecialChars.WILDCARD_MULTI
    trail = parts[-1] is SpecialChars.WILDCARD_MULTI
    if lead:
        parts = parts[1:]
    if trail and parts:
        parts = parts[:-1]
    body = []
    for p in parts:
        if isinstance(p, str):
            body.append(_escape_literal(p))
        elif p is SpecialChars.WILDCARD_MULTI:
            body.append(".*")
        elif p is SpecialChars.WILDCARD_SINGLE:
            body.append(".")
        else:
            raise UnsupportedForWazuh(f"élément de valeur non supporté : {p!r}")
    return ("" if lead else "^") + "".join(body) + ("" if trail else "$")


def value_alternatives(value, notes: list[str]) -> tuple[str, ...]:
    from sigma.types import (
        SigmaBool,
        SigmaCasedString,
        SigmaExpansion,
        SigmaNull,
        SigmaNumber,
        SigmaRegularExpression,
        SigmaString,
    )

    if isinstance(value, SigmaExpansion):  # windash and similar expansions
        return tuple(a for v in value.values for a in value_alternatives(v, notes))
    if isinstance(value, SigmaCasedString):
        return (f"(?-i:{_sigma_string_regex(value)})",)
    if isinstance(value, SigmaString):
        return (_sigma_string_regex(value),)
    if isinstance(value, SigmaNull):
        notes.append("valeur null traduite par « champ vide » : Wazuh ne distingue pas un champ absent")
        return ("^$",)
    if isinstance(value, SigmaRegularExpression):
        # Sigma regexes are case-sensitive unless the |i flag is set. A leading
        # inline group such as (?i) or (?is) is folded into a scoped group so the
        # final pattern keeps its single global (?i) at the very start.
        names = {getattr(f, "name", str(f)).lower() for f in (value.flags or [])}
        on = {"i" for n in names if n.startswith("ignorecase")}
        on |= {"m" for n in names if n.startswith("multiline")} | {"s" for n in names if n.startswith("dotall")}
        rx = value.regexp
        lead = re.match(r"^\(\?([a-zA-Z]+)\)", rx)
        if lead:
            on |= set(lead.group(1))
            rx = rx[lead.end():]
        flags = "".join(sorted(on)) + ("" if "i" in on else "-i")
        for ch, repl in _XML_UNSAFE.items():
            rx = rx.replace(ch, repl)
        if "\\\\" in value.regexp:
            notes.append("regex brute avec backslash : Wazuh double les \\ des chemins, vérifier avec wazuh-logtest")
        return (f"(?{flags}:{rx})",)
    if isinstance(value, SigmaBool):
        return ("^true$" if value.boolean else "^false$",)
    if isinstance(value, SigmaNumber):
        return (f"^{value.number}$",)
    raise UnsupportedForWazuh(f"type de valeur non supporté par le convertisseur Wazuh : {type(value).__name__}")


# ------------------------------------------------------------------- DNF

def _product(dnfs: list[list[frozenset]]) -> list[frozenset]:
    return [frozenset().union(*combo) for combo in itertools.product(*dnfs)]


def to_dnf(node, notes: list[str], max_terms: int) -> list[frozenset]:
    from sigma.conditions import (
        ConditionAND,
        ConditionFieldEqualsValueExpression,
        ConditionNOT,
        ConditionOR,
        ConditionValueExpression,
    )

    if isinstance(node, ConditionFieldEqualsValueExpression):
        if node.field is None:
            raise UnsupportedForWazuh("recherche par mot-clé (sans champ) non supportée")
        return [frozenset({Lit(node.field, value_alternatives(node.value, notes))})]
    if isinstance(node, ConditionValueExpression):
        raise UnsupportedForWazuh("recherche par mot-clé (sans champ) non supportée")
    if isinstance(node, ConditionAND):
        out = _product([to_dnf(a, notes, max_terms) for a in node.args])
    elif isinstance(node, ConditionOR):
        out = [t for a in node.args for t in to_dnf(a, notes, max_terms)]
    elif isinstance(node, ConditionNOT):
        inner = to_dnf(node.args[0], notes, max_terms)
        out = _product([[frozenset({lit.negate()}) for lit in term] for term in inner])
    else:
        raise UnsupportedForWazuh(f"élément de condition non supporté : {type(node).__name__}")
    out = simplify(out)
    if len(out) > max_terms:
        raise UnsupportedForWazuh(f"condition trop complexe : {len(out)} règles Wazuh nécessaires (max {max_terms})")
    return out


def simplify(dnf: list[frozenset]) -> list[frozenset]:
    """Dedupe terms and merge terms that differ by one positive literal on the same field
    (A∧x) ∨ (A∧y)  ->  A∧(x|y). Turns a Sigma value list back into one regex alternation."""
    terms = list(dict.fromkeys(dnf))
    changed = True
    while changed:
        changed = False
        for i, j in itertools.combinations(range(len(terms)), 2):
            a, b = terms[i], terms[j]
            da, db = a - b, b - a
            if len(da) == 1 and len(db) == 1:
                (x,), (y,) = da, db
                if x.field == y.field and not x.neg and not y.neg:
                    merged = (a & b) | {Lit(x.field, tuple(dict.fromkeys(x.alts + y.alts)))}
                    terms = [t for k, t in enumerate(terms) if k not in (i, j)] + [frozenset(merged)]
                    terms = list(dict.fromkeys(terms))
                    changed = True
                    break
    return terms


def _alt(lit: Lit) -> str:
    return lit.alts[0] if len(lit.alts) == 1 else "(?:" + "|".join(lit.alts) + ")"


def field_regex(lits: list[Lit]) -> str:
    pos = [lit for lit in lits if not lit.neg]
    neg = [lit for lit in lits if lit.neg]
    if len(pos) == 1 and not neg:
        return "(?i)" + _alt(pos[0])
    parts = [f"(?=[\\s\\S]*?{_alt(lit)})" for lit in pos] + [f"(?![\\s\\S]*?{_alt(lit)})" for lit in neg]
    return "(?i)^" + "".join(parts)


# --------------------------------------------------------------- convert

def convert(sigma_rule: dict, *, first_id: int = 100500, levels: dict | None = None,
            max_rules: int = 12) -> WazuhConversion:
    from sigma.rule import SigmaRule

    levels = levels or DEFAULT_LEVELS
    ls = sigma_rule.get("logsource", {})
    category = ls.get("category")
    if ls.get("product") != "windows" or category not in LOGSOURCES:
        raise UnsupportedForWazuh(f"logsource non supportée pour Wazuh : {ls}")
    parsed = SigmaRule.from_dict(sigma_rule)
    notes: list[str] = []
    dnf: list[frozenset] = []
    for cond in parsed.detection.parsed_condition:
        dnf += to_dnf(cond.parse(), notes, max_rules)
    dnf = simplify(dnf)
    groups = LOGSOURCES[category]["wazuh_groups"]
    if len(dnf) * len(groups) > max_rules:
        raise UnsupportedForWazuh(f"condition trop complexe : {len(dnf) * len(groups)} règles Wazuh (max {max_rules})")

    if any(lit.neg for term in dnf for lit in term):
        notes.append("exclusion(s) traduites en lookahead négatif : si le champ est absent de l'événement, Wazuh ne déclenche pas")

    mitre = sorted({t.split(".", 1)[1].upper() for t in sigma_rule.get("tags", [])
                    if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})
    title = str(sigma_rule.get("title", "Sigma rule"))
    level = levels.get(str(sigma_rule.get("level", "medium")), 8)
    conv = WazuhConversion(notes=list(dict.fromkeys(notes)))
    rid = first_id
    n_total = len(dnf) * len(groups)
    k = 0
    for group in groups:
        for term in sorted(dnf, key=lambda t: sorted((x.field, x.alts, x.neg) for x in t)):
            k += 1
            by_field: dict[str, list[Lit]] = {}
            for lit in term:
                by_field.setdefault(lit.field, []).append(lit)
            fields = [(wazuh_field(f), field_regex(sorted(lits, key=lambda x: (x.neg, x.alts))))
                      for f, lits in sorted(by_field.items())]
            if all(lit.neg for term_lits in by_field.values() for lit in term_lits):
                raise UnsupportedForWazuh("branche de condition uniquement négative : non traduisible proprement")
            branch = f" | branche {k}/{n_total}" if n_total > 1 else ""
            conv.rules.append(WazuhRule(
                rule_id=rid, level=level, group=group, fields=fields,
                description=f"TTP2Sigma: {title}", mitre=mitre,
                comment=f"sigma id {sigma_rule.get('id', '?')}{branch}".replace("--", "-"),
            ))
            rid += 1
    return conv


def match_event(rules: list[WazuhRule], event: dict, group: str) -> list[int]:
    """Offline approximation of Wazuh matching (Python re instead of PCRE2).

    ``event`` is a Wazuh alert-like dict ({"win": {"eventdata": {...}}}); ``group``
    is the parent Sysmon group the event would belong to (e.g. sysmon_event1).
    Returns the IDs of the rules that fire. Real validation = wazuh-logtest.
    """
    fired = []
    for r in rules:
        if r.group != group:
            continue
        ok = True
        for name, rx in r.fields:
            node = event
            for part in name.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node is None or not re.search(rx, str(node)):
                ok = False
                break
        if ok:
            fired.append(r.rule_id)
    return fired


def sysmon_group(event_id: int | str) -> str:
    """Sysmon event ID -> parent group name used in Wazuh's 0595-win-sysmon_rules.xml."""
    n = int(event_id)
    return f"sysmon_event{n}" if n < 10 else f"sysmon_event_{n}"


def parse_rules_xml(xml_text: str) -> list[WazuhRule]:
    """Read back a rules file produced by TTP2Sigma (for offline simulation)."""
    root = ET.fromstring(xml_text)
    rules = []
    for r in root.iter("rule"):
        rules.append(WazuhRule(
            rule_id=int(r.get("id")), level=int(r.get("level", 0)),
            group=(r.findtext("if_group") or "").strip(),
            fields=[(f.get("name"), f.text or "") for f in r.findall("field")],
            description=r.findtext("description") or "",
            mitre=[m.text for m in r.findall("mitre/id")], comment="",
        ))
    return rules


def wrap_file(rules_xml: list[str], header: str = "") -> str:
    head = f"<!--\n{header}\n-->\n\n" if header else ""
    body = "\n\n".join(rules_xml)
    return f'{head}<group name="ttp2sigma,sigma,">\n\n{body}\n\n</group>\n'


def check_xml(xml_text: str) -> None:
    """Well-formedness + every pcre2 compiles (Python re as a close approximation)."""
    root = ET.fromstring(xml_text)
    for f in root.iter("field"):
        re.compile(f.text or "")
