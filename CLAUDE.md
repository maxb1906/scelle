# Scellé — collecteur d'artefacts volatils Windows

Exe portable Windows (Go + Wails v2) qui collecte en lecture seule les artefacts volatils
(processus, réseau, DNS, persistance, Prefetch/Amcache/Shimcache, journaux), les hache en SHA-256,
consigne chaque action dans un journal chaîné et les scelle dans une archive chiffrée (age).
Exporte une timeline HTML/CSV des dernières 48 h.

**Le cadrage complet est dans `docs/cadrage.md` : le lire avant toute tâche.**

## Règles absolues (ne jamais enfreindre)
- Lecture seule : aucune écriture dans le registre, aucun service, tâche ni pilote créé, aucun journal modifié.
- Aucune écriture sur le volume système de la machine analysée : tout va dans le dossier de sortie choisi.
  Le dossier de données WebView2 (`WebviewUserDataPath`) pointe vers le dossier de sortie, jamais vers %APPDATA%.
- Aucune requête réseau sortante pendant la collecte (WinVerifyTrust en `WTD_CACHE_ONLY_URL_RETRIEVAL`).
- Ne jamais ouvrir LSASS ni lire sa mémoire.
- Horodatages en UTC (RFC 3339, précision ns quand la source le permet).
- Tout fichier produit passe par le `Sink` de `internal/seal` (hachage et journalisation automatiques).
  Jamais d'`os.WriteFile` direct dans un collecteur.
- Ordre de volatilité (RFC 3227) : réseau → processus → DNS → persistance → exécution → journaux.

## Architecture
- `main.go`, `app.go` : point d'entrée. GUI Wails sans argument, CLI (`scelle collect|verify`) avec arguments.
- `internal/collect/<artefact>` : un paquet par artefact, implémente `collect.Collector`.
- `internal/ntfs`, `internal/regf` : lecture NTFS brute et ruches hors ligne (fichiers verrouillés).
- `internal/seal` : hachage, journal chaîné, manifeste, Ed25519, chiffrement age.
- `internal/timeline`, `internal/report` : timeline HTML autonome (aucun CDN) + CSV, fiche de scellé.
- `frontend/` : Svelte + TypeScript.

## Conventions
- Code, identifiants et commentaires en anglais ; docs utilisateur en FR (`docs/fr`) et en EN (`docs/en`).
- Code propre à Windows derrière `//go:build windows`. La logique pure (parseurs, sceau, timeline)
  reste multiplateforme et testée sous Linux avec des fixtures dans `testdata/`.
- Erreur d'un collecteur = consignée dans le journal, la collecte continue. Délai max par collecteur.
- Dépendances : bibliothèque standard d'abord, `golang.org/x/sys/windows` ensuite. Justifier toute autre dépendance.
- Licence GPL-3.0. Commits courts, au présent, en anglais.

## Commandes
- Tests : `go test ./...`
- Vérifier la compilation Windows : `GOOS=windows GOARCH=amd64 go vet ./...`
- Build : `wails build -platform windows/amd64,windows/arm64 -tags webkit2_41 -clean -webview2 error`
  (`-webview2 error` : ne jamais télécharger WebView2). Release complète : `scripts/release.sh` (signature si `SIGN_PFX`).
- Recette Windows : `docs/recette-vm.md`.
- La devbox ne peut pas exécuter le binaire : les tests réels se font sur une VM Windows.
  Indiquer à chaque fin de phase ce que je dois vérifier sur la VM.

## Décisions (me demander pour toute nouvelle décision, ne pas trancher seul)
Tranchées le 2026-11-26 (section 10 de `docs/cadrage.md`) : age clé publique + mot de passe en repli,
liste d'événements étendue, minidumps en v2, collecte partielle signalée en non-admin, signature de code prévue.

## Façon de travailler
Avancer phase par phase (section 8 du cadrage). Plan court avant de coder, commit à chaque étape qui compile
et passe les tests, récapitulatif en fin de phase avec ce qui reste à valider sur Windows.
