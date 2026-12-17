"""Measure the Wazuh converter against the SigmaHQ rule set.

    git clone --depth 1 https://github.com/SigmaHQ/sigma.git
    python scripts/sigmahq_wazuh_coverage.py sigma/rules/windows

Every Windows rule whose category is supported (process_creation, registry_*,
file_event, ...) is converted; the script prints how many convert, the reasons
for the others, and any crash (= converter bug). Useful numbers for the README
and for the interview ("the converter handles X % of SigmaHQ Sysmon rules").
"""

from __future__ import annotations

import collections
import re
import sys
import warnings
from pathlib import Path

import yaml

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ttp2sigma.convert import wazuh as wz  # noqa: E402
from ttp2sigma.taxonomy import LOGSOURCES  # noqa: E402


def _leaves(node):
    from sigma.conditions import ConditionFieldEqualsValueExpression

    if isinstance(node, ConditionFieldEqualsValueExpression):
        yield node
    for a in getattr(node, "args", []) or []:
        yield from _leaves(a)


def _direct_eval(node, values: dict) -> bool:
    """Evaluate the pySigma condition tree directly, leaf by leaf (reference semantics)."""
    from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR

    if isinstance(node, ConditionFieldEqualsValueExpression):
        v = values.get(node.field)
        return v is not None and any(re.search("(?i)" + a, v) for a in wz.value_alternatives(node.value, []))
    if isinstance(node, ConditionAND):
        return all(_direct_eval(a, values) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_direct_eval(a, values) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _direct_eval(node.args[0], values)
    raise TypeError(type(node).__name__)


def _samples(value, rnd) -> list[str]:
    from sigma.types import SigmaExpansion, SigmaString, SpecialChars

    if isinstance(value, SigmaExpansion):
        return [s for v in value.values for s in _samples(v, rnd)]
    if isinstance(value, SigmaString):
        out = []
        for p in value.s:
            out.append(p if isinstance(p, str) else rnd.choice(["", "x", "ab"]) if p is SpecialChars.WILDCARD_MULTI else "z")
        return ["".join(out)]
    return []


def differential(rule: dict, conv, rnd, n_events: int = 40) -> str | None:
    """Random events: the Wazuh rules (DNF) must agree with the direct tree evaluation."""
    from sigma.rule import SigmaRule

    parsed = SigmaRule.from_dict(rule)
    trees = [c.parse() for c in parsed.detection.parsed_condition]
    pool: dict[str, list[str]] = collections.defaultdict(list)
    for t in trees:
        for leaf in _leaves(t):
            pool[leaf.field] += _samples(leaf.value, rnd)
    group = LOGSOURCES[rule["logsource"]["category"]]["wazuh_groups"][0]
    for _ in range(n_events):
        values = {}
        for f, cands in pool.items():
            k = rnd.randint(0, min(3, len(cands))) if cands else 0
            picked = rnd.sample(cands, k) if k else ["junk"]
            v = rnd.choice(["", " "]).join(picked)
            if rnd.random() < 0.5:
                v = v.replace("\\", "\\\\")  # Wazuh-style doubled backslashes
            values[f] = v
        expected = any(_direct_eval(t, values) for t in trees)
        event = {"win": {"eventdata": {f[:1].lower() + f[1:]: v for f, v in values.items()}}}
        got = bool(wz.match_event(conv.rules, event, group))
        if got != expected:
            return f"attendu {expected}, obtenu {got} pour {values}"
    return None


def main(root: str, diff: bool = False) -> int:
    import random

    rnd = random.Random(1337)
    mismatches: list[tuple[str, str]] = []
    ok = 0
    n_rules = 0
    total = 0
    reasons: collections.Counter = collections.Counter()
    crashes: list[tuple[str, str]] = []
    for path in sorted(Path(root).rglob("*.yml")):
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        ls = (rule or {}).get("logsource", {}) if isinstance(rule, dict) else {}
        if ls.get("product") != "windows" or ls.get("category") not in LOGSOURCES or ls.get("service"):
            continue
        total += 1
        try:
            conv = wz.convert(rule, first_id=100000)
            wz.check_xml(wz.wrap_file([conv.to_xml()]))
            ok += 1
            n_rules += len(conv.rules)
            if diff:
                problem = differential(rule, conv, rnd)
                if problem:
                    mismatches.append((str(path), problem[:300]))
        except wz.UnsupportedForWazuh as e:
            reasons[re.sub(r"\d+ règles", "N règles", str(e))[:90]] += 1
        except Exception as e:  # noqa: BLE001
            crashes.append((str(path), f"{type(e).__name__}: {e}"[:200]))
    print(f"Règles SigmaHQ Windows (catégories Sysmon supportées) : {total}")
    print(f"Converties en Wazuh : {ok} ({ok / max(total, 1):.1%}) -> {n_rules} règles Wazuh")
    print("Non converties (raisons) :")
    for r, n in reasons.most_common(12):
        print(f"  {n:5d}  {r}")
    print(f"Plantages (bugs) : {len(crashes)}")
    for p, e in crashes[:15]:
        print(f"  {p}\n    {e}")
    if diff:
        print(f"Test différentiel (40 événements aléatoires par règle) : {len(mismatches)} désaccord(s)")
        for p, e in mismatches[:10]:
            print(f"  {p}\n    {e}")
    return 1 if crashes or mismatches else 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    raise SystemExit(main(args[0] if args else "sigma/rules/windows", diff="--diff" in sys.argv))
