from ttp2sigma.attack import TECHNIQUE_RE, default_db
from ttp2sigma.text import chunk_text, decode_bytes, grounding, normalize, observable_in_source


def test_known_technique():
    t, reason = default_db().check("t1059.001")
    assert reason is None and t.name == "PowerShell"


def test_unknown_and_malformed_technique():
    assert default_db().check("T1059.999")[1].startswith("T1059.999 n'existe pas")
    assert "mal formé" in default_db().check("TA0002")[1]


def test_revoked_technique_points_to_replacement():
    t, reason = default_db().check("T1066")
    assert t.status == "revoked" and "T1027.005" in reason


def test_technique_regex():
    assert TECHNIQUE_RE.findall("voir T1071.001 et T1482, pas TA0002") == ["T1071.001", "T1482"]


def test_grounding_exact_with_typographic_quotes():
    src = normalize("L'attaquant lance « powershell.exe -enc AAA » puis s’arrête.")
    assert grounding('lance "powershell.exe -enc AAA"', src)[0] == "exact"


def test_grounding_rejects_invented_evidence():
    src = normalize("Les opérateurs exécutent whoami /all puis nltest /domain_trusts.")
    status, score = grounding("Les fichiers ont été chiffrés avec l'extension .sable", src)
    assert status == "absent" and score < 0.5


def test_grounding_approx_tolerates_small_drift():
    src = normalize("Les opérateurs exécutent whoami /all puis nltest /domain_trusts pour cartographier le domaine.")
    assert grounding("exécutent whoami /all puis nltest /domain_trusts pour cartographier les domaine", src)[0] == "approx"


def test_observable_must_be_in_text():
    src = normalize(r"rclone.exe copy C:\Users\Public\data mega:backup")
    assert observable_in_source("mega:backup", src)
    assert not observable_in_source("rclone.conf", src)


def test_chunking_keeps_paragraphs():
    text = "\n\n".join(f"Paragraphe {i} " + "x" * 300 for i in range(20))
    chunks = chunk_text(text, max_chars=1000)
    assert len(chunks) > 1 and all(len(c) <= 1000 for c in chunks)
    assert "".join(chunks).count("Paragraphe") == 20


def test_decode_windows_clipboard_bytes():
    assert decode_bytes("tâche planifiée".encode("cp1252")) == "tâche planifiée"
    assert decode_bytes("\ufeffrésumé".encode("utf-8")) == "résumé"
