import copy

from conftest import sigma_rule

from ttp2sigma.attack import default_db
from ttp2sigma.extract import extract_findings
from ttp2sigma.generate import build_sigma, generate_rule, lint, pysigma_check, to_yaml
from ttp2sigma.llm import FakeLLM
from ttp2sigma.models import Finding
from ttp2sigma.text import normalize


def _finding(**kw):
    base = dict(technique_id="T1053.005", behaviour="tâche planifiée", technique_name="Scheduled Task",
                evidence=r"schtasks /create /sc onlogon /tn X /tr C:\Users\Public\edgeupd.exe",
                telemetry="process_creation", observables=[], status="accepted", uid="T1053.005#1")
    base.update(kw)
    return Finding(**base)


# ------------------------------------------------------------------ extraction

def test_guardrails_on_demo_report(report_text, demo_responses):
    res = extract_findings(report_text, FakeLLM(demo_responses), default_db())
    status = {f.technique_id: f.status for f in res.findings}
    assert status["T1486"] == "rejected"          # evidence not in the report
    assert status["T1059.999"] == "rejected"      # technique does not exist
    assert status["T1566.001"] == "no_telemetry"  # e-mail: not visible in Sysmon
    assert len(res.accepted) == 7
    assert res.missed_explicit == ["T1071.001"]
    rclone = next(f for f in res.findings if f.technique_id == "T1567.002")
    assert "rclone.conf" not in rclone.observables and any("rclone.conf" in n for n in rclone.notes)


def test_duplicate_findings_are_flagged(report_text):
    f = {"technique_id": "T1033", "behaviour": "whoami", "evidence": "les opérateurs exécutent whoami /all",
         "telemetry": "process_creation", "observables": []}
    res = extract_findings(report_text, FakeLLM({"extract": {"chunk-0": [{"findings": [f, dict(f)]}]}}), default_db())
    assert [x.status for x in res.findings] == ["accepted", "duplicate"]


# ------------------------------------------------------------------ build / lint

def _resp(items, condition="selection", name="selection"):
    return {"title": "t", "description": "d", "selections": [{"name": name, "items": items}],
            "condition": condition, "falsepositives": ["x"], "level": "high"}


def test_build_sigma_orders_modifiers_and_sets_metadata(today):
    resp = _resp([{"field": "CommandLine", "modifiers": ["all", "contains"], "values": ["/create", "Public"]}])
    rule, errors = build_sigma(resp, _finding(), default_db(), author="a", today=today)
    assert not errors
    assert "CommandLine|contains|all" in rule["detection"]["selection"]
    assert rule["status"] == "experimental" and rule["date"] == "2026-12-17"
    assert "attack.t1053.005" in rule["tags"] and "attack.persistence" in rule["tags"]
    # deterministic id: same technique + evidence -> same UUID
    assert rule["id"] == build_sigma(resp, _finding(), default_db(), author="a", today=today)[0]["id"]


def test_build_sigma_rejects_repeated_key():
    item = {"field": "CommandLine", "modifiers": ["contains"], "values": ["a1b"]}
    _, errors = build_sigma(_resp([item, dict(item)]), _finding(), default_db(), author="a")
    assert errors and "clé répétée" in errors[0]


def test_lint_catches_hallucinated_field():
    rule = sigma_rule({"selection": {"ProcessCommandLine|contains": "schtasks"}, "condition": "selection"})
    errors, _ = lint(rule, _finding(), normalize("schtasks"))
    assert any("ProcessCommandLine" in e for e in errors)


def test_lint_catches_wildcard_and_short_values():
    rule = sigma_rule({"selection": {"CommandLine|contains": ["*", "/c"]}, "condition": "selection"})
    errors, _ = lint(rule, _finding(), "")
    assert any("jokers" in e for e in errors) and any("trop courte" in e for e in errors)


def test_lint_warns_on_lolbin_only_and_ioc_only():
    lol = sigma_rule({"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"})
    assert any("binaire système" in w for w in lint(lol, _finding(), "cmd")[1])
    ioc = sigma_rule({"selection": {"DestinationIp": "203.0.113.45"}, "condition": "selection"},
                     category="network_connection")
    assert any("IOC" in w for w in lint(ioc, _finding(telemetry="network_connection"), "203.0.113.45")[1])


def test_lint_rejects_filter_only_rule():
    rule = sigma_rule({"filter_x": {"Image|endswith": "\\abc.exe"}, "condition": "not filter_x"})
    assert any("que des filtres" in e for e in lint(rule, _finding(), "")[0])


def test_grounding_warning_handles_exe_and_windash():
    rule = sigma_rule({"selection_img": {"Image|endswith": "\\nltest.exe"},
                       "selection_cmd": {"CommandLine|contains|windash": "-domain_trusts"},
                       "condition": "all of selection_*"})
    _, warnings = lint(rule, _finding(), normalize("ils lancent nltest /domain_trusts"))
    assert not any("n'apparaît dans le rapport" in w for w in warnings)


def test_pysigma_detects_undefined_selection():
    rule = sigma_rule({"selection": {"Image|endswith": "\\nltest.exe"}, "condition": "selection and selection_x"})
    errors, _ = pysigma_check(rule)
    assert errors and "selection_x" in errors[0]


def test_yaml_quotes_backslashes():
    rule = sigma_rule({"selection": {"Image|endswith": "\\rundll32.exe"}, "condition": "selection"})
    assert "'\\rundll32.exe'" in to_yaml(rule)


# ------------------------------------------------------------------ repair loop

def test_repair_loop_fixes_hallucinated_field(demo_responses, report_text):
    llm = FakeLLM(copy.deepcopy(demo_responses))
    rr = generate_rule(_finding(), llm, default_db(), normalize(report_text), author="a")
    assert rr.valid and rr.attempts == 2
    assert "ProcessCommandLine" in rr.attempt_log[0][0]
    assert llm.calls == [("rule", "T1053.005#1"), ("repair", "T1053.005#1")]


def test_repair_loop_gives_up_after_max_attempts(report_text):
    bad = _resp([{"field": "ProcessCommandLine", "modifiers": ["contains"], "values": ["schtasks"]}])
    llm = FakeLLM({"rule": {"T1053.005": [bad]}, "repair": {"T1053.005": [bad]}})
    rr = generate_rule(_finding(), llm, default_db(), normalize(report_text), author="a", max_attempts=3)
    assert not rr.valid and rr.attempts == 3 and len(llm.calls) == 3
