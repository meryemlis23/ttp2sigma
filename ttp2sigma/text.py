"""Input handling and grounding helpers (anti-hallucination checks)."""

from __future__ import annotations

import re
import sys
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path

# Double quotes are dropped (French « » come with inner spaces, the LLM rarely
# copies them); apostrophes and dashes are unified.
_QUOTES = str.maketrans({
    "«": None, "»": None, "“": None, "”": None, "„": None, "‟": None, '"': None,
    "‘": "'", "’": "'", "‚": "'", "‛": "'",
    "–": "-", "—": "-", "―": "-", "‐": "-", "‑": "-",
    "\u00a0": " ", "\u202f": " ",
})


def decode_bytes(raw: bytes) -> str:
    """UTF-8 first (with or without BOM), then cp1252 (Windows clipboard/pipe)."""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def read_source(arg: str) -> str:
    """``arg`` is a file path or ``-`` for stdin (pasted text)."""
    raw = sys.stdin.buffer.read() if arg == "-" else Path(arg).read_bytes()
    text = decode_bytes(raw).replace("\r\n", "\n").strip()
    if not text:
        raise ValueError("le texte d'entrée est vide")
    return text


def normalize(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).translate(_QUOTES).lower()
    return re.sub(r"\s+", " ", s).strip()


def _strip_wrapping(s: str) -> str:
    return s.strip(" \"'.,;:()[]")


def grounding(evidence: str, source_norm: str, threshold: float = 0.9) -> tuple[str, float]:
    """Is ``evidence`` actually present in the source text?

    Returns (status, score): ``exact`` | ``approx`` | ``absent``.
    ``source_norm`` must already be ``normalize()``-d.
    """
    ev = _strip_wrapping(normalize(evidence))
    if len(ev) < 8:
        return "absent", 0.0  # too short to prove anything
    if ev in source_norm:
        return "exact", 1.0
    # Anchor on the longest common block, then compare the evidence with the
    # source window aligned on it (tolerates a few changed characters).
    m = SequenceMatcher(None, source_norm, ev, autojunk=False).find_longest_match(
        0, len(source_norm), 0, len(ev)
    )
    if m.size == 0:
        return "absent", 0.0
    start = max(0, m.a - m.b)
    window = source_norm[start:start + len(ev)]
    score = SequenceMatcher(None, window, ev, autojunk=False).ratio()
    return ("approx" if score >= threshold else "absent"), round(score, 2)


def observable_in_source(obs: str, source_norm: str) -> bool:
    o = _strip_wrapping(normalize(obs))
    return len(o) >= 3 and o in source_norm


def chunk_text(text: str, max_chars: int = 3500) -> list[str]:
    """Split on paragraph boundaries; hard-split paragraphs longer than max_chars."""
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    pieces: list[str] = []
    for p in paragraphs:
        while len(p) > max_chars:
            cut = p.rfind(". ", 0, max_chars)
            cut = cut + 1 if cut > max_chars // 2 else max_chars
            pieces.append(p[:cut].strip())
            p = p[cut:].strip()
        if p:
            pieces.append(p)
    chunks: list[str] = []
    current = ""
    for p in pieces:
        if current and len(current) + len(p) + 2 > max_chars:
            chunks.append(current)
            current = p
        else:
            current = f"{current}\n\n{p}" if current else p
    if current:
        chunks.append(current)
    return chunks
