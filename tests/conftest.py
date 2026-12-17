import datetime as dt
import json
import warnings
from pathlib import Path

import pytest

warnings.filterwarnings("ignore", category=SyntaxWarning)

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture
def report_text() -> str:
    return (EXAMPLES / "rapport_sable_rouge.txt").read_text(encoding="utf-8")


@pytest.fixture
def demo_responses() -> dict:
    return json.loads((EXAMPLES / "demo_llm_responses.json").read_text(encoding="utf-8"))


@pytest.fixture
def today() -> dt.date:
    return dt.date(2026, 12, 17)


def sigma_rule(detection: dict, category: str = "process_creation", **extra) -> dict:
    rule = {
        "title": "Test rule",
        "id": "00000000-0000-4000-8000-000000000001",
        "status": "experimental",
        "tags": ["attack.t1059.001"],
        "logsource": {"category": category, "product": "windows"},
        "detection": detection,
        "level": "high",
    }
    rule.update(extra)
    return rule
