# TTP2Sigma

[![tests](https://github.com/meryemlis23/ttp2sigma/actions/workflows/tests.yml/badge.svg)](https://github.com/meryemlis23/ttp2sigma/actions/workflows/tests.yml)

TTP2Sigma lit un texte de threat intelligence collé (rapport CERT, billet d'éditeur, note interne) et en extrait les techniques MITRE ATT&CK avec un LLM local (Mistral via Ollama). Il en tire des règles **Sigma** validées, puis les convertit en **Splunk SPL**, **QRadar AQL** et **règles Wazuh**.

Le LLM propose, des contrôles déterministes vérifient, et c'est l'analyste qui valide. Toutes les règles sortent en `status: experimental` avec un rapport qui explique chaque décision.

```
texte CTI ──► techniques ATT&CK (preuve à l'appui) ──► Sigma ──► SPL · AQL · Wazuh XML ──► rapport
```

## Pourquoi

Transformer un rapport CTI en détections prend des heures : il faut repérer les comportements, choisir la technique ATT&CK, savoir quelle télémétrie les voit, écrire la règle puis la traduire pour chaque SIEM. Un LLM accélère ce travail, mais il invente des techniques, des champs et des preuves. TTP2Sigma encadre donc le LLM par des garde-fous vérifiables et garde un humain à la fin.

## Architecture

```mermaid
flowchart LR
  A[Texte CTI collé] --> B[Découpage en morceaux]
  B --> C["Mistral / Ollama<br/>extraction (JSON contraint)"]
  C --> D{Garde-fous}
  D -- "ID ATT&CK inexistant / révoqué" --> X[Rejeté]
  D -- "preuve absente du texte" --> X
  D -- "pas de télémétrie Sysmon" --> Y[Signalé, pas de règle]
  D --> E["Mistral : règle Sigma<br/>(champs Sysmon imposés par schéma)"]
  E --> F[Lint + pySigma]
  F -- "erreurs renvoyées au LLM" --> E
  F --> G[Splunk SPL]
  F --> H[QRadar AQL]
  F --> I[Wazuh XML]
  G --> R[report.md + fichiers]
  H --> R
  I --> R
```

## Les garde-fous

| # | Contrôle | Comment | Exemple dans la démo |
|---|---|---|---|
| 1 | Décodage contraint | Schéma JSON passé à Ollama (`format`) : le modèle ne peut produire que des champs Sysmon et des modificateurs autorisés | — |
| 2 | Technique ATT&CK réelle | Table locale ATT&CK Enterprise v20.1 (867 techniques, révoquées et dépréciées comprises) | `T1059.999` rejetée |
| 3 | Preuve ancrée | La citation doit se trouver dans le texte, à l'identique ou presque (score ≥ 0,9) | `T1486` rejetée (score 0,38) : hallucination |
| 4 | Observables filtrés | Les chaînes absentes du texte sont ignorées | `rclone.conf` ignoré |
| 5 | Périmètre | Un comportement invisible dans Sysmon est signalé, sans produire de règle | `T1566.001` (e-mail) |
| 6 | Ce qui manque | Les ID cités explicitement dans le texte mais non extraits sont listés | `T1071.001` |
| 7 | Lint | Champs inexistants, jokers seuls, valeurs trop courtes, règle composée uniquement de filtres, règle bruyante (LOLBin seul), règle bâtie sur des IOC seuls, règle sans lien avec le texte | — |
| 8 | pySigma | Parsing officiel, condition, validateurs pySigma | — |
| 9 | Boucle de réparation | Les erreurs sont renvoyées au LLM (3 tentatives au maximum) | `T1053.005` (champ Defender `ProcessCommandLine`), `T1482` (sélection inexistante) |
| 10 | Conversion | Chaque règle est convertie vers les 3 backends ; un échec est rapporté, jamais masqué | — |
| 11 | Humain | `status: experimental`, `author` marqué « analyst review required », rapport détaillé | — |

Les IOC atomiques (IP, hash) ne deviennent pas des règles Sigma : ils sont en bas de la *Pyramid of Pain* et relèvent de listes CDB alimentées par MISP (voir MISP2Wazuh). TTP2Sigma vise les comportements.

## Démarrage rapide

Sous Windows, utilise **Python 3.12** : le backend QRadar exige `regex<2024`, qui n'a pas de wheel pour 3.13.

```powershell
git clone https://github.com/meryemlis23/ttp2sigma.git
cd ttp2sigma
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .

# Démo sans GPU ni Ollama : réponses LLM scriptées (avec erreurs volontaires)
ttp2sigma run examples\rapport_sable_rouge.txt --fake examples\demo_llm_responses.json -o out\demo
ttp2sigma simulate out\demo\wazuh\ttp2sigma_rules.xml examples\sysmon_events_demo.jsonl
```

Résultat de la démo (`out\demo\report.md`) :

| Étape | Résultat |
|---|---|
| Comportements proposés par le LLM | 10 |
| Acceptés après garde-fous | 7 |
| Rejetés par les garde-fous | 2 |
| Non détectables avec Sysmon | 1 |
| Règles Sigma valides | 7/7 (dont 2 réparées) |
| Conversions SPL · AQL · Wazuh | 7/7 · 7/7 · 7/7 (10 règles Wazuh) |

`simulate` rejoue 12 événements Sysmon (7 malveillants, 5 bénins) : toutes les détections attendues sortent et il n'y a aucun faux positif.

### Avec Mistral en local

```powershell
ollama pull mistral
ttp2sigma doctor                       # paquets, ATT&CK, Ollama
Get-Clipboard | Set-Content -Encoding utf8 rapport.txt    # le texte collé
ttp2sigma run rapport.txt --cache .llm-cache -o out\rapport1
```

Pour lire l'entrée standard (`ttp2sigma run -`), exécute d'abord `$OutputEncoding = [Text.Encoding]::UTF8` dans PowerShell 5.1 pour conserver les accents.

`--cache` enregistre chaque réponse du modèle et `--replay .llm-cache` rejoue la session sans Ollama, avec un résultat identique. C'est utile pour une démo en entretien sur un PC sans GPU.

## Commandes

| Commande | Rôle |
|---|---|
| `ttp2sigma run SOURCE` | Pipeline complet. `SOURCE` = fichier ou `-` (entrée standard). Options : `--model`, `--backends splunk,qradar,wazuh`, `--ref URL`, `--cache`, `--replay`, `--fake`, `-c config.yaml` |
| `ttp2sigma check regle.yml…` | Valide et convertit des règles Sigma existantes (SigmaHQ par exemple), sans LLM |
| `ttp2sigma simulate regles.xml events.jsonl` | Teste hors ligne des règles Wazuh sur des événements Sysmon décodés |
| `ttp2sigma doctor` | Vérifie l'installation |
| `ttp2sigma attack-update` | Recharge la table ATT&CK depuis le dépôt MITRE |

## Sorties

```
out/rapport1/
├── report.md              # rapport analyste (FR) : extractions, rejets, règles, conversions
├── run.json               # même contenu, exploitable par script
├── source.txt             # texte analysé
├── sigma/*.yml            # règles valides
├── rejected/*.yml         # règles restées invalides après réparation
├── splunk/*.spl
├── qradar/*.aql
└── wazuh/ttp2sigma_rules.xml
```

## Le convertisseur Wazuh

Il n'existe pas de backend pySigma officiel pour Wazuh : celui-ci est écrit pour le projet (`ttp2sigma/convert/wazuh.py`).

1. pySigma parse la règle : modificateurs, jokers et `1 of selection_*` sont résolus.
2. L'arbre de condition est mis en **forme normale disjonctive**. Wazuh fait un ET entre les `<field>` d'une règle, donc chaque bloc ET devient une règle Wazuh et le OU donne plusieurs règles.
3. Toutes les contraintes portant sur un même champ forment **une seule regex PCRE2** : alternance pour les listes, lookaheads pour `|all`, lookaheads négatifs pour les exclusions.
4. Les spécificités de Wazuh sont prises en compte : champs `win.eventdata.commandLine`, backslashes doublés par le décodeur eventchannel (`\` devient `\\{1,2}`), parents `<if_group>sysmon_event1` (et suivants) vérifiés dans le ruleset Wazuh 4.14.

Mesure sur SigmaHQ (commit `f4a212d`, 15/12/2026, avec `scripts/sigmahq_wazuh_coverage.py --diff`) :

- 1 818 règles Windows des catégories Sysmon supportées ;
- **1 744 converties (95,9 %)**, soit 3 463 règles Wazuh, **0 plantage** ;
- **0 désaccord** au test différentiel : sur 40 événements aléatoires par règle, les règles Wazuh générées donnent le même verdict que l'évaluation directe de la condition Sigma ;
- non converties : 59 conditions trop complexes (plus de 12 règles Wazuh), 13 `cidr`, 1 `fieldref`, 1 branche purement négative.

## Limites connues

- **Périmètre v1 :** Windows et Sysmon uniquement. Pas de Security 4688, pas de Linux/auditd, pas de cloud. Entrée en texte seulement (pas de PDF ni d'URL).
- **LLM 7B :** il peut manquer des techniques (les ID cités dans le texte sont alors signalés) ou produire des règles trop larges ou trop étroites. L'ancrage prouve que la phrase existe, pas que le mapping ATT&CK est juste.
- **Wazuh :** une seule alerte par événement, et une règle native (920xx) peut l'emporter sur la nôtre. Une exclusion sur un champ absent de l'événement ne déclenche pas. Les regex brutes contenant des `\` sont à vérifier. La validation finale se fait en lab (voir LAB_SETUP.md).
- **QRadar :** les noms de propriétés (`"Process Path"`, `Command`…) dépendent du DSM et sont à vérifier dans ta console. Le backend AQL n'est plus maintenu, d'où le maintien de pySigma en 0.11.
- **Splunk :** la requête suppose la source Sysmon standard ; il faut ajouter ton index.
- **Dépendance :** `pyparsing` 3.3 casse les conditions `and not` de pySigma 0.11, d'où la version épinglée en dessous de 3.3 (couvert par un test).

## Structure

```
ttp2sigma/
├── cli.py            # run / check / simulate / doctor / attack-update
├── pipeline.py       # orchestration et écriture des sorties
├── extract.py        # étape 1 : texte -> techniques + garde-fous
├── generate.py       # étape 2 : JSON LLM -> Sigma, lint, pySigma, boucle de réparation
├── prompts.py        # prompts et schémas JSON envoyés à Ollama
├── llm.py            # Ollama, cache record/replay, LLM scripté
├── attack.py         # table ATT&CK hors ligne
├── taxonomy.py       # catégories Sysmon, champs autorisés, groupes Wazuh
├── text.py           # lecture, normalisation, ancrage des preuves
├── report.py         # rapport Markdown
└── convert/          # SPL, AQL (pySigma) et Wazuh (maison)
tests/                # 55 tests pytest
scripts/              # couverture SigmaHQ, génération des fixtures de démo
examples/             # rapport fictif « Sable Rouge », réponses scriptées, événements Sysmon
```

## Lien avec les autres projets

TTP2Sigma est le maillon détection d'un pipeline de lab : **MISP2Wazuh** (IOC vers listes CDB) → **TTP2Sigma** (comportements vers règles) → **SOCopilot** (triage des alertes). Les trois tournent sur le même lab Wazuh/MISP avec le même Mistral local.

## Données

- MITRE ATT&CK® © The MITRE Corporation, sous les ATT&CK Terms of Use.
- Le rapport « Sable Rouge » est entièrement fictif. Les IP proviennent de la plage de documentation RFC 5737.
- Aucune donnée client n'est utilisée : seulement le lab et des sources publiques.
