# Scellé

> **FR** — Figer l'état d'une machine Windows en quelques secondes, sans y toucher.
> **EN** — Live triage collector for Windows — collect, hash, seal.

> **Suite [Établi](https://github.com/maxb1906/etabli)** — suite d'intervention — migration de poste, remise, nettoyage, collecte forensic (anciennement dans Géomètre). Piloté par la console `etabli.exe` (profil « Incident » (en premier, ordre de volatilité)) ; reste utilisable seul. Contrat commun des suites : [socle v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md).

> **[Établi](https://github.com/maxb1906/etabli) suite** — intervention suite — computer migration, handover, clean-up, forensic collection (formerly in Géomètre). Driven by the `etabli.exe` console (“Incident” profile (first, order of volatility)); still usable on its own. Common suite contract: [socle v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md).

Scellé est un exécutable portable Windows (Go + Wails) pour le premier intervenant. Lancé depuis une clé USB, il
collecte **en lecture seule** les artefacts volatils d'un poste suspect, hache chaque fichier en SHA-256, consigne
chaque action dans un journal chaîné, puis scelle le tout dans une archive chiffrée (age). Il produit aussi une fiche
de scellé imprimable et une timeline des 48 dernières heures, en HTML autonome et en CSV.

## Ce qui est collecté

Ordre de volatilité (RFC 3227) : réseau → processus → DNS → persistance → exécution → journaux.

| Palier | Artefacts |
|---|---|
| Réseau et système | Connexions TCP/UDP v4+v6 avec PID (et heure d'ouverture TCP), ARP/NDP, routes, interfaces, fichier hosts ; identité de la machine, horloge, uptime, fuseau, stratégie d'audit, sessions, partages, lecteurs |
| Processus | PID/PPID, ligne de commande, utilisateur, intégrité, heure de création, arbre (avec gestion du PID recyclé), DLL chargées, SHA-256 et signature Authenticode/catalogue (hors ligne), image supprimée. **LSASS n'est jamais ouvert.** |
| Cache DNS | `MSFT_DNSClientCache` (WMI) |
| Persistance | Run/RunOnce/RunOnceEx/Policies (HKLM, Wow6432Node, chaque profil, y compris les `NTUSER.DAT` non chargés), Winlogon, IFEO/SilentProcessExit, AppInit, AutoRun de cmd, Active Setup, services (LastWrite, signature), tâches planifiées (XML + TaskCache, tâches cachées), abonnements WMI, dossiers Démarrage, extensions Chrome/Edge/Brave/Firefox |
| Traces d'exécution | Prefetch (MAM/Xpress Huffman), Amcache (lecture NTFS brute), Shimcache |
| Journaux | 4624, 4625, 4688, 4672, 4697, 4698, 4720, 4732, 1102 (Security), 7045, 104 (System), 4104 (PowerShell), Sysmon 1/3/11/13 si présent : `.evtx` filtré **et** JSON |

Les heuristiques marquent les éléments « à vérifier » ou « suspect » (binaire non signé dans `%TEMP%`, usurpation de nom,
Office → PowerShell, `-enc`, LOLBins avec URL, tâche cachée, journal effacé…). **Un marquage est une aide au tri, jamais un verdict.**

## Démarrage rapide

```text
E:\scelle.exe                      ← interface graphique (5 écrans)
E:\scelle.exe collect --out E:\ --case 2026-042 --operator "M. Dupont" --reason "alerte AV"
E:\scelle.exe verify E:\SCELLE_PC01_20261126-140312Z.scelle --identity analyste.agekey
```

Préparer une « trousse » (chez l'analyste, une fois par client ou par dossier) :

```text
scelle keygen --out trousse --label "Client ACME"
  → trousse\scelle.json       à copier à côté de scelle.exe sur la clé USB (clé publique + clé de signature)
  → trousse\analyste.agekey   à garder chez l'analyste (clé privée de déchiffrement)
```

Sans trousse, l'archive est chiffrée par mot de passe (age/scrypt, 12 caractères minimum).

Interface en **français, néerlandais et anglais** (boutons FR / NL / EN en haut à droite ; langue de Windows par
défaut, choix mémorisé). Les rapports natifs (fiche, timeline) restent en français. Nederlandstalige samenvatting :
[README.nl.md](README.nl.md).

## Garanties

- Aucune écriture dans le registre. Aucun service, pilote ni tâche créé. Aucun journal modifié. Aucune requête réseau
  (`WinVerifyTrust` en mode cache uniquement).
- Rien n'est écrit sur le volume système : la sortie et le profil WebView2 de l'interface vont sur le support externe.
  La boîte de dialogue native de choix de dossier n'est pas utilisée, car elle écrit des MRU dans `HKCU`.
- Horodatages en UTC (RFC 3339, en nanosecondes quand la source le permet).
- Ce que Scellé laisse lui-même sur la machine (Prefetch de `scelle.exe`, 4688…) est documenté dans le manifeste
  (`scelle_footprint`).
- `scelle verify` recalcule toutes les empreintes, vérifie la chaîne du journal et la signature Ed25519. Toute
  altération d'un octet de l'archive est détectée.

## Documentation

- Français : [guide du technicien](docs/fr/guide-technicien.md) · [guide de l'analyste](docs/fr/guide-analyste.md) · [artefacts : ce qu'ils prouvent](docs/fr/artefacts.md)
- English: [technician guide](docs/en/technician-guide.md) · [analyst guide](docs/en/analyst-guide.md) · [artefacts: what they prove](docs/en/artifacts.md)
- Développement : [docs/dev.md](docs/dev.md) · Recette sur VM : [docs/recette-vm.md](docs/recette-vm.md) · Cadrage : [docs/cadrage.md](docs/cadrage.md)

## Compilation

```text
go test ./...
GOOS=windows GOARCH=amd64 go vet ./...
wails build -platform windows/amd64,windows/arm64 -tags webkit2_41 -clean -webview2 error
scripts/release.sh            # build + SHA256SUMS (+ signature si SIGN_PFX est défini)
```

Cibles : Windows 10/11 et Server 2016 à 2025, en amd64 et arm64. Sans WebView2 (Server), utiliser la CLI.

## Version Linux (CLI)

`make linux` produit `dist/scelle-linux-amd64` et `dist/scelle-linux-arm64` (statiques, sans interface graphique).
`sudo ./scelle-linux-amd64 collect --out /media/usb --case 2026-042 --operator "M. B." --recipient age1…` collecte
système, réseau (sockets avec PID), processus (y compris exécutables supprimés), persistance Linux (cron, systemd, rc.local,
ld.so.preload, authorized_keys, profils shell, modules noyau), journaux texte et historiques shell, avec le même sceau
(journal chaîné, SHA-256, signature, archive age, fiche, timeline). Sans root : collecte partielle signalée.
Journal systemd binaire (journald) : non exporté en v1 (lacune signalée). Recette : `docs/RECETTE.md`.

## Mode suite (console Géomètre)

`scelle suite info --json` et `scelle suite run --profile <id> --out <dossier> --data <dossier>` implémentent le [contrat suite v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md) : aucune fenêtre, événements NDJSON sur la sortie standard, rapports natifs et `result.json` dans `--out`, codes de sortie 0 à 8. C'est ainsi que les consoles [Établi](https://github.com/maxb1906/etabli) et [Géomètre](https://github.com/maxb1906/geometre) pilotent l'outil, en local ou à distance. La conformité est vérifiée en CI par le kit du socle.

## Licence

GPL-3.0. Voir [LICENSE](LICENSE).
