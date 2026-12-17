"""MITRE ATT&CK Enterprise lookup (offline, bundled table).

The bundled file is generated from mitre-attack/attack-stix-data by
``ttp2sigma attack-update`` so validation works without network access.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "attack_enterprise.json"
STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    status: str  # active | revoked | deprecated
    replaced_by: str | None = None


class AttackDB:
    def __init__(self, path: Path = DATA_FILE):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.version: str = data.get("attack_version", "?")
        self._t: dict[str, Technique] = {
            tid: Technique(
                id=tid,
                name=e["name"],
                tactics=tuple(e.get("tactics", [])),
                platforms=tuple(e.get("platforms", [])),
                status=e.get("status", "active"),
                replaced_by=e.get("replaced_by"),
            )
            for tid, e in data["techniques"].items()
        }

    @staticmethod
    def normalize(tid: str) -> str:
        return (tid or "").strip().upper()

    def get(self, tid: str) -> Technique | None:
        return self._t.get(self.normalize(tid))

    def check(self, tid: str) -> tuple[Technique | None, str | None]:
        """Return (technique, None) if usable, else (technique_or_None, reason_fr)."""
        norm = self.normalize(tid)
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", norm):
            return None, f"identifiant mal formé : « {tid} »"
        t = self._t.get(norm)
        if t is None:
            return None, f"{norm} n'existe pas dans ATT&CK Enterprise v{self.version}"
        if t.status == "revoked":
            hint = f" (remplacée par {t.replaced_by})" if t.replaced_by else ""
            return t, f"{norm} est révoquée dans ATT&CK{hint}"
        if t.status == "deprecated":
            return t, f"{norm} est dépréciée dans ATT&CK"
        return t, None

    def __len__(self) -> int:
        return len(self._t)


@lru_cache(maxsize=1)
def default_db() -> AttackDB:
    return AttackDB()


def build_table_from_stix(bundle: dict) -> dict:
    """Convert an ATT&CK STIX bundle into the compact table shipped with the package."""
    objs = bundle["objects"]
    version = next(
        (o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?"
    )
    by_stix = {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        ext = [r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if ext:
            by_stix[o["id"]] = ext[0]["external_id"]
    revoked_by = {
        by_stix[o["source_ref"]]: by_stix[o["target_ref"]]
        for o in objs
        if o["type"] == "relationship"
        and o.get("relationship_type") == "revoked-by"
        and o["source_ref"] in by_stix
        and o["target_ref"] in by_stix
    }
    techniques = {}
    for o in objs:
        if o["type"] != "attack-pattern" or o["id"] not in by_stix:
            continue
        tid = by_stix[o["id"]]
        status = "revoked" if o.get("revoked") else ("deprecated" if o.get("x_mitre_deprecated") else "active")
        entry = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "status": status,
        }
        if tid in revoked_by:
            entry["replaced_by"] = revoked_by[tid]
        techniques[tid] = entry
    return {
        "source": "mitre-attack/attack-stix-data enterprise-attack.json",
        "attack_version": version,
        "techniques": dict(sorted(techniques.items())),
    }


def update_from_network(url: str = STIX_URL, dest: Path = DATA_FILE) -> tuple[str, int]:
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 (fixed https URL)
        bundle = json.load(resp)
    table = build_table_from_stix(bundle)
    dest.write_text(json.dumps(table, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    default_db.cache_clear()
    return table["attack_version"], len(table["techniques"])
