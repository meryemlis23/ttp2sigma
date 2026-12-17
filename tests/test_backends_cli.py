import io
import json
import sys

import pytest
from conftest import EXAMPLES, sigma_rule

from ttp2sigma.cli import main
from ttp2sigma.convert import to_qradar, to_splunk, to_wazuh
from ttp2sigma.llm import CachedLLM, FakeLLM, LLMError

RULE = sigma_rule({"selection_img": {"Image|endswith": "\\schtasks.exe"},
                   "selection_cmd": {"CommandLine|contains|all": ["/create", "\\Users\\Public\\"]},
                   "filter": {"ParentImage|startswith": "C:\\Windows\\CCM\\"},
                   "condition": "all of selection_* and not filter"})


def test_splunk_uses_sysmon_source_and_eventcode():
    c = to_splunk(RULE)
    assert c.ok and 'EventCode=1' in c.output and "Sysmon/Operational" in c.output and "NOT ParentImage" in c.output


def test_qradar_field_mapping():
    c = to_qradar(RULE)
    assert c.ok and '"Event ID"=1' in c.output and "LOWER(Command) LIKE" in c.output


def test_qradar_falls_back_to_payload_for_unmapped_field():
    rule = sigma_rule({"selection": {"QueryName|endswith": ".mega.nz"}, "condition": "selection"}, category="dns_query")
    c = to_qradar(rule)
    assert c.ok and "payload" in c.output.lower() and any("payload" in n for n in c.notes)


def test_pipelines_do_not_leak_between_backends():
    """pySigma pipelines mutate rules: converting twice must give identical output."""
    assert to_splunk(RULE).output == to_splunk(RULE).output
    to_qradar(RULE)
    assert to_wazuh(RULE, 100500)[0].ok


def test_and_not_condition_regression():
    """pyparsing 3.3 breaks 'x and not y' in pySigma 0.11 (pinned <3.3 in pyproject)."""
    assert to_splunk(RULE).ok


# ------------------------------------------------------------------ CLI

def test_cli_run_demo(tmp_path):
    out = tmp_path / "out"
    rc = main(["run", str(EXAMPLES / "rapport_sable_rouge.txt"), "--fake", str(EXAMPLES / "demo_llm_responses.json"),
               "-o", str(out), "--date", "2026-12-17", "--ref", "https://example.org/sable-rouge"])
    assert rc == 0
    assert len(list((out / "sigma").glob("*.yml"))) == 7
    assert len(list((out / "splunk").glob("*.spl"))) == 7
    assert len(list((out / "qradar").glob("*.aql"))) == 7
    report = (out / "report.md").read_text(encoding="utf-8")
    assert "hallucination probable" in report and "T1071.001" in report and "Tentative 1 refusée" in report
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    assert run["wazuh_rule_count"] == 10 and sum(r["valid"] for r in run["rules"]) == 7
    assert "https://example.org/sable-rouge" in (out / "sigma" / f"{run['rules'][0]['file']}.yml").read_text()


def test_cli_run_from_stdin(tmp_path, monkeypatch, report_text):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(report_text.encode("cp1252", "replace"))))
    out = tmp_path / "out"
    assert main(["run", "-", "--fake", str(EXAMPLES / "demo_llm_responses.json"), "-o", str(out),
                 "--backends", "wazuh"]) == 0
    assert (out / "wazuh" / "ttp2sigma_rules.xml").exists() and not list((out / "splunk").glob("*"))


def test_cli_check_existing_rule(tmp_path, capsys):
    import yaml

    p = tmp_path / "r.yml"
    p.write_text(yaml.safe_dump(RULE), encoding="utf-8")
    assert main(["check", str(p)]) == 0
    out = capsys.readouterr().out
    assert "-- splunk" in out and "<rule id=" in out


def test_cli_simulate(tmp_path, capsys):
    out = tmp_path / "out"
    main(["run", str(EXAMPLES / "rapport_sable_rouge.txt"), "--fake", str(EXAMPLES / "demo_llm_responses.json"),
          "-o", str(out)])
    rc = main(["simulate", str(out / "wazuh" / "ttp2sigma_rules.xml"), str(EXAMPLES / "sysmon_events_demo.jsonl")])
    assert rc == 0 and "0 écart(s)" in capsys.readouterr().out


# ------------------------------------------------------------------ cache / replay

def test_cache_records_then_replays(tmp_path):
    inner = FakeLLM({"extract": {"chunk-0": [{"findings": []}]}})
    rec = CachedLLM(inner, tmp_path, model_tag="ollama:mistral")
    kw = dict(stage="extract", key="chunk-0", system="s", prompt="p", schema={})
    assert rec.complete_json(**kw) == {"findings": []}
    replay = CachedLLM(None, tmp_path, replay_only=True, model_tag="ollama:mistral")
    assert replay.complete_json(**kw) == {"findings": []}
    with pytest.raises(LLMError, match="aucune réponse enregistrée"):
        replay.complete_json(**{**kw, "prompt": "autre texte"})
