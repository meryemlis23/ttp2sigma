"""Regenerate examples/demo_llm_responses.json (scripted LLM answers for the demo and tests).

The answers mimic what Mistral returns for examples/rapport_sable_rouge.txt, plus
deliberate mistakes to exercise the guardrails:
  * T1486  -> evidence that is not in the report (hallucination)
  * T1059.999 -> technique ID that does not exist
  * T1567.002 -> an observable that is not in the report
  * T1053.005 -> first rule uses a Defender field (ProcessCommandLine) -> repaired
  * T1482  -> first rule's condition names a missing selection -> repaired
"""
import json
from pathlib import Path

B = "\\"  # one backslash


def item(field, mods, values):
    return {"field": field, "modifiers": mods, "values": values}


def sel(name, *items):
    return {"name": name, "items": list(items)}


def rule(title, desc, selections, condition, fps, level):
    return {"title": title, "description": desc, "selections": selections,
            "condition": condition, "falsepositives": fps, "level": level}


extract = {"findings": [
    {"technique_id": "T1566.001", "behaviour": "Envoi d'un e-mail d'hameçonnage avec une pièce jointe Word piégée.",
     "evidence": "Les victimes ont reçu un e-mail d'hameçonnage contenant une pièce jointe Word piégée nommée Facture_Novembre.docm.",
     "telemetry": "none", "observables": ["Facture_Novembre.docm"]},
    {"technique_id": "T1204.002", "behaviour": "La victime ouvre le document et Word lance PowerShell.",
     "evidence": "WINWORD.EXE a démarré powershell.exe",
     "telemetry": "process_creation", "observables": ["WINWORD.EXE", "powershell.exe"]},
    {"technique_id": "T1059.001", "behaviour": "Exécution de PowerShell masquée avec une commande encodée en Base64.",
     "evidence": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
     "telemetry": "process_creation", "observables": ["powershell.exe -nop -w hidden -enc"]},
    {"technique_id": "T1059.999", "behaviour": "Exécution d'une macro VBA.",
     "evidence": "la macro lance PowerShell", "telemetry": "process_creation", "observables": []},
    {"technique_id": "T1053.005", "behaviour": "Création d'une tâche planifiée au logon pointant vers C:\\Users\\Public.",
     "evidence": f"schtasks /create /sc onlogon /tn MicrosoftEdgeUpdateCore /tr C:{B}Users{B}Public{B}edgeupd.exe /rl highest",
     "telemetry": "process_creation", "observables": ["schtasks /create /sc onlogon", f"C:{B}Users{B}Public{B}edgeupd.exe"]},
    {"technique_id": "T1033", "behaviour": "Découverte de l'utilisateur courant et de ses privilèges avec whoami.",
     "evidence": "les opérateurs exécutent whoami /all", "telemetry": "process_creation", "observables": ["whoami /all"]},
    {"technique_id": "T1482", "behaviour": "Découverte des relations d'approbation du domaine avec nltest.",
     "evidence": "nltest /domain_trusts /all_trusts pour cartographier les relations d'approbation du domaine",
     "telemetry": "process_creation", "observables": ["nltest /domain_trusts /all_trusts"]},
    {"technique_id": "T1003.001", "behaviour": "Extraction de la mémoire LSASS via comsvcs.dll et rundll32.",
     "evidence": f"La mémoire du processus LSASS est extraite avec la commande rundll32.exe C:{B}Windows{B}System32{B}comsvcs.dll, MiniDump 624 C:{B}Users{B}Public{B}lsass.dmp full.",
     "telemetry": "process_creation", "observables": ["rundll32.exe", "comsvcs.dll", "MiniDump"]},
    {"technique_id": "T1567.002", "behaviour": "Exfiltration des documents vers MEGA avec rclone.",
     "evidence": f"Les documents collectés sont envoyés vers un stockage cloud MEGA avec rclone.exe copy C:{B}Users{B}Public{B}data mega:backup --transfers 8.",
     "telemetry": "process_creation", "observables": ["rclone.exe", "mega:backup", "--transfers", "rclone.conf"]},
    {"technique_id": "T1486", "behaviour": "Chiffrement des fichiers des serveurs.",
     "evidence": "Les fichiers des serveurs ont été chiffrés avec l'extension .sable",
     "telemetry": "file_event", "observables": [".sable"]},
]}

rules = {
    "T1204.002": [rule(
        "Microsoft Office Application Spawning PowerShell",
        "Detects Word, Excel or PowerPoint starting PowerShell, typical of malicious macro documents.",
        [sel("selection_parent", item("ParentImage", ["endswith"], [B + "winword.exe", B + "excel.exe", B + "powerpnt.exe"])),
         sel("selection_child", item("Image", ["endswith"], [B + "powershell.exe", B + "pwsh.exe"]))],
        "all of selection_*", ["Rare legitimate Office add-ins that call PowerShell"], "high")],
    "T1059.001": [rule(
        "Hidden PowerShell With Encoded Command",
        "Detects PowerShell started with an encoded command line, often used to hide the payload.",
        [sel("selection_img", item("Image", ["endswith"], [B + "powershell.exe", B + "pwsh.exe"])),
         sel("selection_ofn", item("OriginalFileName", [], ["PowerShell.EXE", "pwsh.dll"])),
         sel("selection_enc", item("CommandLine", ["contains", "windash"], [" -enc ", " -ec ", " -encodedcommand "])),
         sel("filter_sccm", item("ParentImage", ["startswith"], [f"C:{B}Windows{B}CCM{B}"]))],
        "(selection_img or selection_ofn) and selection_enc and not filter_sccm",
        ["Configuration management agents (SCCM, Intune scripts) using encoded commands"], "high")],
    "T1053.005": [
        rule("Scheduled Task Created From Public Folder", "Detects schtasks creating a task that runs a binary from C:\\Users\\Public.",
             [sel("selection", item("Image", ["endswith"], [B + "schtasks.exe"]),
                  item("ProcessCommandLine", ["contains", "all"], ["/create", f"{B}Users{B}Public{B}"]))],
             "selection", ["Software installers using the Public folder"], "high"),
        rule("Scheduled Task Created From Public Folder", "Detects schtasks creating a task that runs a binary from C:\\Users\\Public.",
             [sel("selection_img", item("Image", ["endswith"], [B + "schtasks.exe"])),
              sel("selection_cmd", item("CommandLine", ["contains", "all"], ["/create", f"{B}Users{B}Public{B}"]))],
             "all of selection_*", ["Software installers using the Public folder"], "high"),
    ],
    "T1033": [rule(
        "Whoami Executed With All Or Privileges Flag",
        "Detects whoami used to list the current user's groups and privileges, common after initial access.",
        [sel("selection_img", item("Image", ["endswith"], [B + "whoami.exe"])),
         sel("selection_cmd", item("CommandLine", ["contains", "windash"], [" -all", " -priv"]))],
        "all of selection_*", ["Administrators and support scripts"], "low")],
    "T1482": [
        rule("Domain Trust Discovery With Nltest", "Detects nltest enumerating domain trusts.",
             [sel("selection_img", item("Image", ["endswith"], [B + "nltest.exe"])),
              sel("selection_cmd", item("CommandLine", ["contains", "windash"], ["-domain_trusts", "-all_trusts", "-trusted_domains"]))],
             "selection_img and selection_trust", ["Domain administrators troubleshooting trusts"], "medium"),
        rule("Domain Trust Discovery With Nltest", "Detects nltest enumerating domain trusts.",
             [sel("selection_img", item("Image", ["endswith"], [B + "nltest.exe"])),
              sel("selection_cmd", item("CommandLine", ["contains", "windash"], ["-domain_trusts", "-all_trusts", "-trusted_domains"]))],
             "selection_img and selection_cmd", ["Domain administrators troubleshooting trusts"], "medium"),
    ],
    "T1003.001": [rule(
        "LSASS Dump Via Comsvcs MiniDump",
        "Detects rundll32 calling the MiniDump export of comsvcs.dll, used to dump LSASS memory.",
        [sel("selection_img", item("Image", ["endswith"], [B + "rundll32.exe"])),
         sel("selection_ofn", item("OriginalFileName", [], ["RUNDLL32.EXE"])),
         sel("selection_dll", item("CommandLine", ["contains"], ["comsvcs"])),
         sel("selection_func", item("CommandLine", ["contains"], ["MiniDump", "#24"]))],
        "(selection_img or selection_ofn) and selection_dll and selection_func",
        ["Unlikely"], "critical")],
    "T1567.002": [rule(
        "Rclone Copy To Cloud Storage",
        "Detects rclone, or a renamed copy using rclone syntax, copying data to MEGA or other cloud remotes.",
        [sel("selection_img", item("Image", ["endswith"], [B + "rclone.exe"])),
         sel("selection_cli", item("CommandLine", ["contains", "all"], [" copy ", " mega:"]))],
        "selection_img or selection_cli",
        ["Legitimate backups with rclone (check the remote and the user)"], "high")],
}

data = {"extract": {"chunk-0": [extract]}, "rule": rules, "repair": {k: v[1:] for k, v in rules.items() if len(v) > 1}}
out = Path(__file__).resolve().parent.parent / "examples" / "demo_llm_responses.json"
out.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
print(f"écrit : {out}")
