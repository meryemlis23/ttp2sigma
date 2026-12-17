"""Conversions through official pySigma backends (Splunk SPL, QRadar AQL) + Wazuh.

pySigma processing pipelines mutate the rule object, so every conversion parses a
fresh copy of the rule.
"""

from __future__ import annotations

import warnings

from ..models import ConversionResult
from . import wazuh as wz

warnings.filterwarnings("ignore", category=SyntaxWarning)  # noisy escape warnings in the QRadar backend


def _fresh(rule: dict):
    from sigma.rule import SigmaRule

    return SigmaRule.from_dict(rule)


def to_splunk(rule: dict) -> ConversionResult:
    from sigma.backends.splunk import SplunkBackend
    from sigma.pipelines.splunk import splunk_windows_pipeline
    from sigma.pipelines.sysmon import sysmon_pipeline

    try:
        queries = SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline()).convert_rule(_fresh(rule))
        return ConversionResult("splunk", True, "\n".join(queries),
                                notes=["préfixer par l'index Sysmon de ton Splunk, ex. index=sysmon"])
    except Exception as e:  # noqa: BLE001
        return ConversionResult("splunk", False, error=str(e))


def to_qradar(rule: dict) -> ConversionResult:
    """AQL with the QRadar field mapping; falls back to payload search if a field is not mapped."""
    from sigma.backends.QRadarAQL import QRadarAQLBackend
    from sigma.pipelines.QRadarAQL import QRadarAQL_fields_pipeline, QRadarAQL_payload_pipeline
    from sigma.pipelines.sysmon import sysmon_pipeline

    try:
        q = QRadarAQLBackend(sysmon_pipeline() + QRadarAQL_fields_pipeline()).convert_rule(_fresh(rule))
        return ConversionResult("qradar", True, "\n".join(q),
                                notes=["noms de propriétés du DSM Windows : vérifier dans Log Activity de ton QRadar"])
    except Exception as e1:  # noqa: BLE001
        try:
            q = QRadarAQLBackend(sysmon_pipeline() + QRadarAQL_payload_pipeline()).convert_rule(_fresh(rule))
            return ConversionResult("qradar", True, "\n".join(q),
                                    notes=[f"mode payload (recherche texte, plus lente) : {e1}"])
        except Exception as e2:  # noqa: BLE001
            return ConversionResult("qradar", False, error=f"{e1} / payload : {e2}")


def to_wazuh(rule: dict, first_id: int, levels: dict | None = None) -> tuple[ConversionResult, list[wz.WazuhRule]]:
    try:
        conv = wz.convert(rule, first_id=first_id, levels=levels)
        xml = conv.to_xml()
        wz.check_xml(wz.wrap_file([xml]))
        return ConversionResult("wazuh", True, xml, notes=conv.notes), conv.rules
    except wz.UnsupportedForWazuh as e:
        return ConversionResult("wazuh", False, error=f"non supporté : {e}"), []
    except Exception as e:  # noqa: BLE001
        return ConversionResult("wazuh", False, error=str(e)), []
