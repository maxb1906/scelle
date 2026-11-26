# Artefacts : ce qu'ils prouvent et ne prouvent pas

| Source (timeline) | Prouve | Ne prouve pas | Horodatage |
|---|---|---|---|
| `processus` | Le processus tournait au moment de la collecte | Comment le binaire est arrivé ; le lanceur d'origine si le parent a disparu | Création du processus (fiable) |
| `reseau` | Connexion existante, rattachée au PID | Une connexion fermée juste avant | Ouverture de la connexion TCP (pile TCP) |
| `dns` | Nom résolu récemment par le client DNS | Quel processus l'a demandé ; quand | État observé à la collecte (TTL restant) |
| `prefetch` | Exécution, 8 dernières dates, compteur | Réussite de l'exécution, utilisateur | Date réelle d'exécution |
| `amcache` | Présence ou installation du binaire, SHA-1 | Exécution à elle seule | LastWrite de clé (≈ première exécution/installation) |
| `shimcache` | Le fichier a été vu par le système | **Exécution (Windows 10/11)** | Modification du fichier listé |
| `evenements` | Événement enregistré par Windows | Absence ≠ rien (audit désactivé, journal tourné ou effacé) | Horodatage de l'événement |
| `services` | Configuration actuelle du service | Date d'installation exacte | LastWrite de la clé |
| `taches` | Tâche présente, action, déclencheurs | Date d'enregistrement (déclarative) | Création TaskCache, sinon date déclarée |
| `registre` | Entrée de persistance présente | Date propre à chaque valeur | LastWrite de la clé parente |
| `demarrage` | Fichier lancé à l'ouverture de session | Dates fiables (timestomping possible) | Modification du fichier |
| `wmi` | Abonnement permanent présent | — | Aucun horodatage fiable |
| `navigateur` | Extension installée, permissions, source | — | Date déclarée par le navigateur |

## Marquages

- **suspect** : combinaison rarement légitime. Exemples : binaire non signé dans un dossier utilisateur, usurpation
  de nom système, Office → PowerShell, PowerShell `-enc`/`-w hidden`/`IEX`, LOLBin avec URL, tâche cachée
  (SD supprimé), Debugger IFEO, journal effacé, ajout au groupe Administrateurs.
- **à vérifier** : élément inhabituel mais souvent légitime. Exemples : binaire signé dans `AppData`, service récent,
  tâche marquée Hidden, extension hors store.
- **info** : contexte.

Les règles sont dans `internal/heuristics/rules.json`. Un marquage ne remplace pas l'analyse.
