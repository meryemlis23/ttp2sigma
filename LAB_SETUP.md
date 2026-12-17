# Guide lab TTP2Sigma

Le but : générer les règles sur le PC hôte, les déployer dans Wazuh, rejouer les comportements sur la VM Windows et capturer l'alerte. Prends un **snapshot** de chaque VM avant de commencer.

| Machine | Rôle |
|---|---|
| PC hôte Windows (32 Go) | Python, TTP2Sigma, Ollama + Mistral |
| VM Ubuntu | Wazuh manager (et MISP) |
| VM Windows 10 | Agent Wazuh + Sysmon, on y rejoue les comportements |
| VM QRadar CE (optionnelle) | Ne pas la lancer en même temps qu'Ollama (RAM) |

## 1. Ollama et Mistral (PC hôte)

```powershell
ollama --version          # >= 0.5 (structured outputs)
ollama pull mistral
ollama run mistral "Réponds juste OK"
```

Mistral 7B quantifié occupe environ 4 à 5 Go de RAM ou de VRAM. Sur CPU seul, compte quelques minutes par rapport : le timeout par appel est de 600 s, réglable dans `config.yaml`. TTP2Sigma fixe `num_ctx: 8192` à chaque requête, car le contexte par défaut d'Ollama est trop court pour un rapport.

## 2. Installer TTP2Sigma (PC hôte)

```powershell
cd ttp2sigma
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
pytest -q                 # 55 tests
ttp2sigma doctor
```

## 3. Première exécution

```powershell
# a) Démo scriptée, pour vérifier la chaîne sans LLM
ttp2sigma run examples\rapport_sable_rouge.txt --fake examples\demo_llm_responses.json -o out\demo

# b) Vrai Mistral sur le même rapport, en enregistrant les réponses
ttp2sigma run examples\rapport_sable_rouge.txt --cache .llm-cache -o out\mistral

# c) Rejouer l'enregistrement plus tard (entretien, PC sans GPU)
ttp2sigma run examples\rapport_sable_rouge.txt --replay .llm-cache -o out\replay
```

Compare `out\demo\report.md` et `out\mistral\report.md`. Le vrai modèle ne fera pas exactement les mêmes choix. Note ce qu'il rate et ce qu'il invente : c'est un excellent matériau pour l'oral et pour la section Limites du README.

## 4. Sysmon (VM Windows)

1. Télécharge Sysmon (Sysinternals) et une configuration publique, par exemple SwiftOnSecurity `sysmon-config` ou olafhartong `sysmon-modular`.
2. Dans un PowerShell administrateur :
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
3. Vérifie dans l'Observateur d'événements : *Journaux des applications et des services > Microsoft > Windows > Sysmon > Operational*.

## 5. Agent Wazuh (VM Windows)

Dans `C:\Program Files (x86)\ossec-agent\ossec.conf`, ajoute :

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

```powershell
Restart-Service WazuhSvc
```

## 6. Déployer les règles (VM Ubuntu)

```powershell
# depuis le PC hôte
scp out\mistral\wazuh\ttp2sigma_rules.xml <user>@<ip-vm-wazuh>:/tmp/
```

```bash
sudo cp /tmp/ttp2sigma_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/ttp2sigma_rules.xml
sudo chmod 660 /var/ossec/etc/rules/ttp2sigma_rules.xml
# aucun ID en double (la commande ne doit rien afficher)
sudo grep -ho 'rule id="[0-9]*"' /var/ossec/etc/rules/*.xml | sort | uniq -d
sudo systemctl restart wazuh-manager
sudo grep -iE "error|critical" /var/ossec/logs/ossec.log | tail -n 20
```

Si le manager ne redémarre pas, retire le fichier, redémarre, puis lis l'erreur dans `ossec.log`. Elle indique la règle et la ligne fautives.

## 7. Rejouer les comportements (VM Windows, PowerShell administrateur)

Ce sont des versions inoffensives qui produisent les mêmes événements Sysmon. Pour aller plus loin, Atomic Red Team (`Invoke-AtomicTest T1053.005 -ShowDetailsBrief`) liste les tests de chaque technique.

```powershell
# T1059.001 : PowerShell encodé (la commande décodée est juste "whoami")
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('whoami'))
powershell.exe -nop -enc $enc

# T1053.005 : tâche planifiée vers C:\Users\Public, puis suppression
schtasks /create /sc onlogon /tn TTP2SigmaTest /tr C:\Users\Public\test.exe /rl highest
schtasks /delete /tn TTP2SigmaTest /f

# T1033 et T1482 : découverte (nltest échoue hors domaine, mais l'événement existe)
whoami /all
nltest /domain_trusts /all_trusts

# T1003.001 : appel MiniDump sur un PID inexistant (rien n'est dumpé ; Defender peut bloquer)
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 99999 C:\Users\Public\test.dmp full

# T1567.002 : syntaxe rclone avec une copie inoffensive de cmd.exe
Copy-Item C:\Windows\System32\cmd.exe C:\Users\Public\rclone.exe
C:\Users\Public\rclone.exe /c echo copy C:\Users\Public\data mega:backup
Remove-Item C:\Users\Public\rclone.exe
```

T1204.002 (Word qui lance PowerShell) nécessite Office dans la VM. Sans Office, passe ce test.

## 8. Vérifier l'alerte

- Dans le tableau de bord : Threat Hunting, filtre `rule.groups: ttp2sigma`. Capture l'alerte avec `rule.id`, `rule.mitre.id` et `data.win.eventdata.commandLine`.
- Sur le manager :
  ```bash
  sudo grep '"ttp2sigma"' /var/ossec/logs/alerts/alerts.json | tail -n 5 | jq '.rule.id, .rule.description, .data.win.eventdata.commandLine'
  ```

**Pas d'alerte ?**
1. Wazuh n'émet qu'**une alerte par événement**. Une règle native (920xx, même parent `sysmon_event1`) a pu l'emporter : cherche l'alerte du même événement et note son `rule.id`. Pour que ta règle affine la règle native, rattache-la par `<if_sid>ID_natif</if_sid>` (la règle enfant est évaluée après). Sinon, note dans le README que la détection existe déjà nativement.
2. L'événement arrive-t-il ? Active temporairement `<logall_json>yes</logall_json>` dans `ossec.conf` du manager, puis regarde `/var/ossec/logs/archives/archives.json`.
3. Ta regex matche-t-elle ? Copie la partie `data` de l'événement dans un fichier `.jsonl` et lance `ttp2sigma simulate ttp2sigma_rules.xml event.jsonl`.

## 9. wazuh-logtest (optionnel)

`wazuh-logtest` ne sait pas décoder directement les événements eventchannel. Le contournement courant consiste à surcharger **temporairement** la règle 60000 pour qu'elle accepte du JSON. Ajoute ceci dans `/var/ossec/etc/rules/local_rules.xml` :

```xml
<group name="windows,">
  <rule id="60000" level="0" overwrite="yes">
    <category>ossec</category>
    <decoded_as>json</decoded_as>
    <field name="win.system.providerName">\.+</field>
    <options>no_full_log</options>
    <description>TEST logtest - A RETIRER</description>
  </rule>
</group>
```

```bash
jq -c 'del(._comment, ._expect)' examples/sysmon_events_demo.jsonl | head -n 1 | sudo /var/ossec/bin/wazuh-logtest
```

⚠️ **Retire la surcharge et redémarre le manager après le test.** Sinon, les vrais événements Windows ne déclenchent plus aucune règle.

## 10. QRadar CE et Splunk (optionnels)

- **QRadar :** génère d'abord les règles avec Ollama, arrête Ollama, puis démarre la VM QRadar. Dans *Log Activity > Advanced Search*, colle l'AQL. Vérifie que les propriétés (`"Process Path"`, `Command`, `"Parent Process Path"`, `"Event ID"`) existent dans ton DSM Windows ; sinon, adapte-les. Si une règle est en mode payload, c'est indiqué dans le rapport.
- **Splunk (Free ou essai) :** ajoute ton index (`index=sysmon …`) et adapte `source=` à ton input (`WinEventLog:` ou `XmlWinEventLog:`).

## 11. Mesurer le convertisseur Wazuh sur SigmaHQ

```powershell
git clone --depth 1 https://github.com/SigmaHQ/sigma.git ..\sigma
python scripts\sigmahq_wazuh_coverage.py ..\sigma\rules\windows --diff
```

## 12. Captures pour le README GitHub

1. Le tableau « Résumé » de `report.md`.
2. Une règle Sigma et sa conversion Wazuh côte à côte.
3. L'alerte dans le tableau de bord Wazuh (ID 1005xx, MITRE, ligne de commande).
4. La sortie de `ttp2sigma simulate`.
5. Un rejet par garde-fou (hallucination) dans le rapport.

## Dépannage

| Symptôme | Cause et solution |
|---|---|
| `Ollama injoignable` | Lance l'application Ollama ou `ollama serve` |
| `modèle « mistral » absent` | `ollama pull mistral` |
| `réponse non JSON` ou délai dépassé | Baisse `chunk_chars` (2000) et augmente `timeout` |
| `pip` tente de compiler `regex` | Python 3.13 sous Windows : utilise Python 3.12 |
| `'str' object is not callable` dans pySigma | pyparsing 3.3 : `pip install "pyparsing<3.3"` |
| Accents perdus avec `Get-Clipboard \| ttp2sigma run -` | `$OutputEncoding = [Text.Encoding]::UTF8`, ou passe par un fichier |
| Le manager Wazuh ne démarre plus | Retire `ttp2sigma_rules.xml` et lis `ossec.log` |
