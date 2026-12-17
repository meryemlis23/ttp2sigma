import json
import random
import re

import pytest
from conftest import EXAMPLES, sigma_rule

from ttp2sigma.convert import wazuh as wz


def _event(**eventdata):
    return {"win": {"eventdata": {k[:1].lower() + k[1:]: v for k, v in eventdata.items()}}}


def _fires(rule, **eventdata) -> bool:
    conv = wz.convert(rule)
    return bool(wz.match_event(conv.rules, _event(**eventdata), "sysmon_event1"))


def test_field_names_group_and_mitre():
    conv = wz.convert(sigma_rule({"selection": {"ParentImage|endswith": "\\winword.exe"}, "condition": "selection"}))
    (r,) = conv.rules
    assert r.group == "sysmon_event1"
    assert r.fields == [("win.eventdata.parentImage", r"(?i)\\{1,2}winword\.exe$")]
    assert r.mitre == ["T1059.001"] and r.level == 11


@pytest.mark.parametrize("path", [r"C:\Windows\System32\rundll32.exe", r"C:\\Windows\\System32\\rundll32.exe"])
def test_single_and_doubled_backslashes(path):
    rule = sigma_rule({"selection": {"Image": "C:\\Windows\\System32\\rundll32.exe"}, "condition": "selection"})
    assert _fires(rule, Image=path)
    assert not _fires(rule, Image=r"C:\Windows\System32\rundll32.exe.bak")


def test_contains_all_uses_lookaheads():
    rule = sigma_rule({"selection": {"CommandLine|contains|all": ["comsvcs", "MiniDump"]}, "condition": "selection"})
    assert _fires(rule, CommandLine="rundll32 C:\\x\\comsvcs.dll, MiniDump 624 out full")
    assert _fires(rule, CommandLine="MINIDUMP then COMSVCS")  # order-free, case-insensitive
    assert not _fires(rule, CommandLine="rundll32 comsvcs.dll, Control")


def test_windash_expansion():
    rule = sigma_rule({"selection": {"CommandLine|contains|windash": " -enc "}, "condition": "selection"})
    for cmd in ("powershell -enc AAA", "powershell /enc AAA", "powershell –enc AAA"):
        assert _fires(rule, CommandLine=cmd)
    assert not _fires(rule, CommandLine="powershell -encoding utf8")


def test_or_becomes_several_rules_and_not_becomes_negative_lookahead():
    rule = sigma_rule({
        "selection_img": {"Image|endswith": "\\powershell.exe"},
        "selection_ofn": {"OriginalFileName": "PowerShell.EXE"},
        "selection_enc": {"CommandLine|contains": " -enc "},
        "filter": {"ParentImage|startswith": "C:\\Windows\\CCM\\"},
        "condition": "(selection_img or selection_ofn) and selection_enc and not filter",
    })
    conv = wz.convert(rule)
    assert len(conv.rules) == 2
    assert any("(?!" in rx for r in conv.rules for _, rx in r.fields)
    base = dict(Image=r"C:\x\powershell.exe", OriginalFileName="PowerShell.EXE", CommandLine="powershell -enc A")
    assert _fires(rule, ParentImage=r"C:\Windows\explorer.exe", **base)
    assert not _fires(rule, ParentImage=r"C:\Windows\CCM\CcmExec.exe", **base)


def test_value_list_stays_one_regex():
    rule = sigma_rule({"selection": {"Image|endswith": ["\\a1.exe", "\\b2.exe", "\\c3.exe"]}, "condition": "selection"})
    (r,) = wz.convert(rule).rules
    assert r.fields[0][1].count("|") == 2


def test_multi_field_exclusion_expands_correctly():
    rule = sigma_rule({"selection": {"Image|endswith": "\\cmd.exe"},
                       "filter": {"User": "SYSTEM", "ParentImage|endswith": "\\services.exe"},
                       "condition": "selection and not filter"})
    assert len(wz.convert(rule).rules) == 2  # not(A and B) = not A or not B
    assert not _fires(rule, Image=r"C:\cmd.exe", User="SYSTEM", ParentImage=r"C:\services.exe")
    assert _fires(rule, Image=r"C:\cmd.exe", User="SYSTEM", ParentImage=r"C:\explorer.exe")


def test_null_filter_means_field_must_be_present():
    rule = sigma_rule({"selection": {"Image|endswith": "\\cmd.exe"}, "filter": {"Description": None},
                       "condition": "selection and not filter"})
    assert _fires(rule, Image=r"C:\cmd.exe", Description="Windows Command Processor")
    assert not _fires(rule, Image=r"C:\cmd.exe", Description="")


def test_regex_with_leading_inline_flag_is_rescoped():
    rule = sigma_rule({"selection": {"CommandLine|re": "(?i)invoke-.*mimikatz"}, "condition": "selection"})
    (r,) = wz.convert(rule).rules
    assert r.fields[0][1] == "(?i)(?i:invoke-.*mimikatz)"
    re.compile(r.fields[0][1])
    assert _fires(rule, CommandLine="IEX; Invoke-Mimikatz")


def test_xml_special_chars_are_escaped():
    rule = sigma_rule({"selection": {"CommandLine|contains": "a<b&c>d"}, "condition": "selection"})
    xml = wz.wrap_file([wz.convert(rule).to_xml()])
    wz.check_xml(xml)
    assert r"a\x3cb\x26c\x3ed" in xml


def test_registry_event_emits_one_rule_per_group():
    rule = sigma_rule({"selection": {"TargetObject|contains": "\\CurrentVersion\\Run"}, "condition": "selection"},
                      category="registry_event")
    groups = [r.group for r in wz.convert(rule).rules]
    assert groups == ["sysmon_event_12", "sysmon_event_13", "sysmon_event_14"]


@pytest.mark.parametrize("detection,category,msg", [
    ({"keywords": ["mimikatz"], "condition": "keywords"}, "process_creation", "mot-clé"),
    ({"selection": {"DestinationIp|cidr": "10.0.0.0/8"}, "condition": "selection"}, "network_connection",
     "SigmaCIDRExpression"),
])
def test_unsupported_features_are_reported(detection, category, msg):
    with pytest.raises(wz.UnsupportedForWazuh, match=msg):
        wz.convert(sigma_rule(detection, category=category))


def test_non_windows_logsource_is_rejected():
    rule = sigma_rule({"selection": {"Image|endswith": "/curl"}, "condition": "selection"})
    rule["logsource"] = {"category": "process_creation", "product": "linux"}
    with pytest.raises(wz.UnsupportedForWazuh):
        wz.convert(rule)


def test_too_complex_condition_is_refused():
    det = {f"selection{i}": {"Image|endswith": f"\\x{i}.exe", "Description|contains": f"d{i}x"} for i in range(5)}
    det["condition"] = "1 of selection*"
    # 5 OR-branches is fine...
    assert len(wz.convert(sigma_rule(det)).rules) == 5
    det["filter"] = {"User": "u1x", "Company": "c1x", "Product": "p1x"}
    det["condition"] = "1 of selection* and not filter"
    with pytest.raises(wz.UnsupportedForWazuh, match="trop complexe"):
        wz.convert(sigma_rule(det), max_rules=12)  # 5 x 3 = 15 branches


def test_differential_against_direct_evaluation():
    """Random events: the DNF rules must agree with evaluating the condition tree directly."""
    from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
    from sigma.rule import SigmaRule

    rule = sigma_rule({
        "sel_a": {"CommandLine|contains": ["aaa", "bbb"]},
        "sel_b": {"CommandLine|contains|all": ["ccc", "ddd"], "Image|endswith": "\\eee.exe"},
        "filter_1": {"ParentImage|contains": "fff", "User": "ggg"},
        "filter_2": {"CommandLine|contains": "hhh"},
        "condition": "(sel_a or sel_b) and not 1 of filter_*",
    })
    conv = wz.convert(rule)

    def direct(node, values):
        if isinstance(node, ConditionFieldEqualsValueExpression):
            return any(re.search("(?i)" + a, values[node.field]) for a in wz.value_alternatives(node.value, []))
        if isinstance(node, ConditionAND):
            return all(direct(a, values) for a in node.args)
        if isinstance(node, ConditionOR):
            return any(direct(a, values) for a in node.args)
        if isinstance(node, ConditionNOT):
            return not direct(node.args[0], values)
        raise TypeError(node)

    tree = SigmaRule.from_dict(rule).detection.parsed_condition[0].parse()
    tokens = {"CommandLine": ["aaa", "bbb", "ccc", "ddd", "hhh"], "Image": ["x\\eee.exe", "x\\zzz.exe"],
              "ParentImage": ["fff", "zzz"], "User": ["ggg", "zzz"]}
    rnd = random.Random(7)
    positives = 0
    for _ in range(400):
        values = {f: " ".join(rnd.sample(t, rnd.randint(1, len(t)))) for f, t in tokens.items()}
        values["User"] = rnd.choice(tokens["User"])
        expected = direct(tree, values)
        positives += expected
        assert bool(wz.match_event(conv.rules, _event(**values), "sysmon_event1")) == expected, values
    assert 20 < positives < 380


def test_demo_rules_on_demo_events(tmp_path, report_text):
    """Full chain on the demo: every expected technique fires, nothing fires on benign events."""
    from ttp2sigma.cli import main

    out = tmp_path / "out"
    assert main(["run", str(EXAMPLES / "rapport_sable_rouge.txt"), "--fake",
                 str(EXAMPLES / "demo_llm_responses.json"), "-o", str(out), "--date", "2026-12-17"]) == 0
    rules = wz.parse_rules_xml((out / "wazuh" / "ttp2sigma_rules.xml").read_text(encoding="utf-8"))
    by_id = {r.rule_id: r for r in rules}
    for line in (EXAMPLES / "sysmon_events_demo.jsonl").read_text(encoding="utf-8").splitlines():
        ev = json.loads(line)
        fired = wz.match_event(rules, ev, wz.sysmon_group(ev["win"]["system"]["eventID"]))
        got = {m for rid in fired for m in by_id[rid].mitre}
        assert got == set(ev["_expect"]), ev["_comment"]
