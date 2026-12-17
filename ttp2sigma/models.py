from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    technique_id: str
    behaviour: str
    evidence: str
    telemetry: str
    observables: list[str] = field(default_factory=list)
    chunk: int = 0
    technique_name: str = ""
    # accepted | rejected | no_telemetry | duplicate
    status: str = "pending"
    grounding: str = ""
    reasons: list[str] = field(default_factory=list)  # why rejected
    notes: list[str] = field(default_factory=list)  # warnings on accepted findings
    uid: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ExtractionResult:
    findings: list[Finding]
    chunks: int
    explicit_ids: list[str]
    missed_explicit: list[str]

    @property
    def accepted(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "accepted"]


@dataclass
class ConversionResult:
    backend: str
    ok: bool
    output: str = ""
    error: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class RuleResult:
    finding: Finding
    sigma: dict | None = None
    yaml_text: str = ""
    valid: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    attempts: int = 0
    attempt_log: list[list[str]] = field(default_factory=list)  # errors per attempt
    conversions: dict[str, ConversionResult] = field(default_factory=dict)
    filename: str = ""
