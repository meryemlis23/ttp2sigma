# Changelog

## 0.1.0 - 2026-12-17

Première version.

- Pipeline texte CTI -> techniques ATT&CK -> règles Sigma -> Splunk SPL, QRadar AQL, règles Wazuh.
- Mistral en local via Ollama, sorties JSON contraintes par schéma.
- Garde-fous : technique ATT&CK réelle (v20.1), preuve ancrée dans le texte, observables filtrés, lint, validation pySigma, boucle de réparation.
- Convertisseur Sigma -> Wazuh maison (DNF + PCRE2) : 95,9 % des règles SigmaHQ Sysmon converties, 0 désaccord au test différentiel.
- Commandes `run`, `check`, `simulate`, `doctor`, `attack-update` ; cache record/replay pour les démos.
- Démo fictive « Sable Rouge » et 55 tests pytest, CI GitHub Actions.
