---
projet: Scellé
statut: cadrage
date: 2026-11-26
stack: Go + Wails
licence: GPL-3.0
depot: maxb1906/scelle
famille: [Arpent, Aplomb, Jalon, Rodage, Cadastre, Tamis]
tags: [dev, forensic, dfir, windows, wails]
---

# Scellé — collecteur d'artefacts volatils Windows

> *Mettre sous scellés* : saisir, emballer, sceller, consigner. C'est exactement ce que fait l'outil : il saisit l'état volatil d'une machine, l'emballe dans une archive chiffrée, la scelle par empreintes SHA-256 et consigne chaque geste dans une chaîne de traçabilité.

- **Nom** : Scellé (dépôt et binaire sans accent : `scelle`, `scelle.exe`)
- **Accroche FR** : « Figer l'état d'une machine Windows en quelques secondes, sans y toucher. »
- **Accroche EN** : « Live triage collector for Windows — collect, hash, seal. »
- **Autres noms écartés** : Constat, Relevé, Empreinte, Prélèvement

---

## 1. Problème et utilisateur

Quand un poste se comporte bizarrement (alerte AV, utilisateur qui a cliqué, process inconnu), les traces les plus utiles disparaissent vite : connexions réseau, cache DNS, processus en mémoire, journaux qui tournent. Le technicien n'a ni le temps ni les outils pour les relever proprement, et ce qu'il relève à la main (captures d'écran, `netstat` copié dans un Bloc-notes) n'a aucune valeur de preuve.

**Utilisateurs cibles**
- Technicien support / admin sys de PME, premier sur place (« first responder »), pas forcément analyste.
- Analyste DFIR qui reçoit l'archive et l'ouvre ailleurs.

**Promesse** : un double-clic depuis une clé USB → moins de 60 s de collecte → une archive chiffrée, hachée, avec une fiche de scellé et une timeline lisible des 48 dernières heures.

---

## 2. Principes directeurs

1. **Empreinte minimale (pas « zéro »)** — Lancer un exe modifie forcément la machine (Prefetch de `scelle.exe`, mémoire, handles). L'objectif est de ne rien écrire d'autre sur le volume système et de **documenter** ce que l'outil a lui-même laissé (section « Empreinte de Scellé » dans le manifeste).
2. **Lecture seule stricte** — Aucune clé de registre, aucun service, aucun pilote installé, aucune tâche créée, aucun journal vidé. Pas de « remédiation » (c'est le rôle d'Aplomb).
3. **Ordre de volatilité (RFC 3227)** — Le plus volatil d'abord : réseau → processus → cache DNS → persistance → historiques d'exécution → journaux.
4. **Tout est haché, tout est horodaté en UTC** — Chaque artefact a son SHA-256 au moment de la collecte, chaque action est consignée.
5. **Portable** — Un seul exe, aucune installation, fonctionne depuis une clé USB ou un partage réseau.
6. **Hors ligne** — Aucune requête réseau sortante pendant la collecte (pas de vérification de révocation de certificats, pas de NTP, pas de télémétrie).

---

## 3. Périmètre fonctionnel v1

### 3.1 Exécution et mémoire ciblée

| Artefact | Source technique | Remarques |
|---|---|---|
| Processus actifs | `NtQuerySystemInformation` / Toolhelp32 | PID, PPID, nom, chemin image, ligne de commande (PEB), utilisateur, session, heure de création, intégrité |
| Arbre de processus | reconstruit depuis PPID + heure de création | Gérer la réutilisation de PID (parent mort, PID recyclé) |
| DLL chargées | `EnumProcessModulesEx` / `Module32First` | Chemin, base, taille, SHA-256 du fichier sur disque |
| Signatures | `WinVerifyTrust` avec `WTD_CACHE_ONLY_URL_RETRIEVAL` + catalogues | Mode cache uniquement pour rester hors ligne |
| Hash des images | SHA-256 des exe/DLL en cours | Mise en cache par chemin pour ne pas hacher 200 fois `ntdll.dll` |
| Image supprimée | exe en mémoire dont le fichier n'existe plus | Signal fort |

**Heuristiques « suspect » (marquage, pas verdict)**
- Binaire non signé exécuté depuis `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\Users\Public`, `C:\ProgramData`, Téléchargements.
- Usurpation de nom : `svchost.exe`, `lsass.exe`, `csrss.exe`… hors de `System32`, ou avec un parent anormal.
- Filiations anormales : Office / navigateur / lecteur PDF → `cmd`, `powershell`, `wscript`, `mshta`, `rundll32`, `regsvr32`.
- PowerShell avec `-enc`, `-w hidden`, `IEX`, `DownloadString`.
- LOLBins avec URL en argument (`certutil -urlcache`, `bitsadmin`, `mshta http…`).
- Processus parent disparu + enfant réseau actif.

**Hors v1** : dump mémoire complet (nécessite un pilote type WinPmem), minidumps de processus. *Option v2* : minidump opt-in des seuls processus marqués suspects, **LSASS exclu**.

### 3.2 Persistance

| Mécanisme | Source |
|---|---|
| `Run`, `RunOnce`, `RunOnceEx`, `Policies\Explorer\Run` | HKLM, HKLM\Wow6432Node, HKCU et **tous les profils** (HKU chargés + `NTUSER.DAT` non chargés lus en NTFS brut) |
| Winlogon | `Userinit`, `Shell`, `Notify` |
| IFEO | `Debugger`, `GlobalFlag` / `SilentProcessExit` |
| Services | `HKLM\SYSTEM\CurrentControlSet\Services` : ImagePath, type de démarrage, compte, **LastWrite de la clé** pour dater les services récents, signature du binaire |
| Tâches planifiées | XML de `C:\Windows\System32\Tasks` + `TaskCache` du registre (détecte les tâches cachées par suppression du SD) |
| WMI Event Subscriptions | `root\subscription` : `__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, `__FilterToConsumerBinding` (requêtes WQL lecture seule) |
| Dossiers Démarrage | All Users + chaque profil |
| Extensions navigateur | Chrome, Edge, Brave (`Extensions\*\manifest.json` + `Preferences`), Firefox (`extensions.json`) : id, nom, version, permissions, date d'installation, source (store / sideload) |

### 3.3 Traces récentes

| Artefact | Source | Ce que ça prouve |
|---|---|---|
| Prefetch | `C:\Windows\Prefetch\*.pf` (compression MAM / Xpress Huffman → `RtlDecompressBufferEx`) | Exécution + 8 dernières dates + compteur + fichiers référencés |
| Amcache | `C:\Windows\appcompat\Programs\Amcache.hve` (verrouillé → lecture NTFS brute) | Présence/installation, SHA-1 du binaire, chemin |
| Shimcache | `HKLM\SYSTEM\…\AppCompatCache` (registre vivant) | Présence du fichier ; **pas une preuve d'exécution** sur Win10/11 — l'indiquer dans la timeline |
| Connexions réseau | `GetExtendedTcpTable` / `GetExtendedUdpTable` (v4 + v6) | État, IP/ports, PID → processus |
| Cache DNS | classe WMI `MSFT_DNSClientCache` (`root\StandardCimv2`) | Domaines résolus récemment |
| Journaux | `EvtQuery` | voir ci-dessous |
| Contexte | table ARP, routes, interfaces, partages montés, sessions ouvertes, utilisateurs connectés | |

**Événements collectés (fenêtre configurable, 48 h par défaut)**

| ID | Journal | Sens |
|---|---|---|
| 4624 / 4625 | Security | Ouverture de session réussie / échouée (type de logon, IP source) |
| 4688 | Security | Création de processus — **souvent désactivé** : Scellé relève l'état de la stratégie d'audit et le signale |
| 7045 | System | Installation de service |
| *Ajouts proposés* : 4672, 4698, 4720, 4732, 1102, 104 | Security / System | Privilèges spéciaux, tâche créée, compte créé, ajout à un groupe, **journal effacé** |
| *Ajouts proposés* : 4104 | PowerShell/Operational | Script Block Logging |
| *Si présent* : Sysmon 1, 3, 11, 13 | Sysmon/Operational | Process, réseau, fichiers, registre |

Les événements sont stockés **bruts** (export `.evtx` filtré via `EvtExportLog`) **et** parsés (JSON), pour qu'un analyste puisse reprendre le brut dans ses propres outils.

### 3.4 Timeline

- Schéma normalisé unique : `horodatage_utc`, `source`, `type`, `description`, `utilisateur`, `pid`, `chemin`, `sha256`, `marquage` (info / à vérifier / suspect), `fiabilité_horodatage` (ex. « date réelle d'exécution » vs « LastWrite de clé »).
- **HTML autonome** : un seul fichier, aucun CDN, filtres par source / marquage / texte, zoom sur une plage horaire, lien de chaque ligne vers l'artefact brut.
- **CSV** compatible Timeline Explorer (Eric Zimmerman).
- Fenêtre par défaut 48 h, réglable (6 h, 24 h, 7 j, tout).

---

## 4. Scellement et chaîne de traçabilité

### 4.1 Structure de l'archive

```
SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>.scelle      (archive chiffrée)
└── (déchiffrée)
    ├── manifest.json          ← liste de tous les fichiers + SHA-256 + taille + horodatage
    ├── manifest.json.sig      ← signature Ed25519 du manifeste (optionnelle)
    ├── journal.jsonl          ← journal d'actions chaîné
    ├── fiche-scelle.html      ← fiche imprimable à signer
    ├── timeline.html
    ├── timeline.csv
    ├── systeme/               ← OS, build, fuseau, uptime, décalage horloge, stratégie d'audit
    ├── processus/  reseau/  dns/  persistance/  execution/  evenements/  navigateurs/
    └── brut/                  ← .pf, Amcache.hve, .evtx filtrés, XML de tâches…
SCELLE_<HOST>_<…>.sha256                       (empreinte de l'archive, en clair, à côté)
```

### 4.2 Chaîne de traçabilité

- **Journal chaîné** : chaque ligne de `journal.jsonl` contient l'horodatage UTC, l'action, le résultat, le SHA-256 de l'artefact produit **et le hash de la ligne précédente**. Toute suppression ou modification casse la chaîne.
- **Métadonnées de collecte** : n° de dossier, opérateur, motif, nom de la machine, SID machine, version et SHA-256 de `scelle.exe`, compte d'exécution, élévation, heure locale + UTC + fuseau, uptime.
- **Fiche de scellé** : récapitulatif imprimable (qui, quand, où, empreinte finale de l'archive) avec cases de signature pour les transferts successifs (remis par / reçu par / date).
- **Vérification** : `scelle verify <archive>` recalcule toutes les empreintes, vérifie la chaîne du journal et la signature.

### 4.3 Chiffrement — décision à prendre

| Option | Pour | Contre |
|---|---|---|
| **age (X25519, clé publique de l'analyste)** — *recommandé* | Le technicien qui collecte ne peut pas lire l'archive ; aucun mot de passe à taper ni à faire circuler ; format moderne et simple ; bibliothèque Go officielle | L'analyste a besoin de `age` ou de Scellé pour ouvrir |
| age en mode mot de passe (scrypt) | Pas de gestion de clés | Mot de passe à transmettre |
| ZIP AES-256 (WinZip AE-2) | S'ouvre avec 7-Zip | Noms de fichiers en clair, implémentations Go moins solides |

Proposition : **clé publique age embarquée dans un fichier de config à côté de l'exe** (une « trousse » par client / dossier), mot de passe en repli.

---

## 5. Architecture technique

```
scelle/
├── cmd/scelle/            ← point d'entrée : GUI Wails par défaut, CLI si arguments
├── internal/
│   ├── collect/           ← un collecteur par artefact, interface commune
│   │   ├── process/  network/  dns/  persistence/  prefetch/
│   │   ├── amcache/  shimcache/  eventlog/  wmi/  browser/
│   ├── ntfs/              ← lecture NTFS brute des fichiers verrouillés (mutualisable avec Cadastre)
│   ├── regf/              ← parseur de ruches hors ligne (Amcache, NTUSER.DAT)
│   ├── heuristics/        ← règles de marquage (YAML embarqué)
│   ├── timeline/          ← normalisation + rendu HTML/CSV
│   ├── seal/              ← hachage, journal chaîné, manifeste, signature, chiffrement age
│   └── report/            ← fiche de scellé
├── frontend/              ← même stack front que Tamis
└── docs/  (FR + EN)
```

**Interface commune des collecteurs**
```go
type Collector interface {
    Name() string
    Volatility() int              // ordre de passage
    NeedsAdmin() bool
    Collect(ctx context.Context, out Sink) error  // Sink hache et journalise tout ce qui est écrit
}
```
Exécution par paliers de volatilité, collecteurs d'un même palier en parallèle, délai max par collecteur (un collecteur bloqué ne bloque pas la collecte), erreurs consignées sans arrêter le reste.

### 5.1 Points Wails spécifiques

- **WebView2 écrit sur le disque** : par défaut Wails crée un dossier de données utilisateur dans `%APPDATA%`. Le rediriger (`WebviewUserDataPath`) **vers le support de sortie** (clé USB), sinon l'outil pollue lui-même le profil analysé.
- **WebView2 absent** (Windows Server 2016/2019, postes durcis) : le même exe doit fonctionner en **mode CLI** (`scelle collect --out E:\ --case 2026-042`). Ce mode sert aussi à l'exécution à distance (PsExec, EDR, GPO).
- **Privilèges** : manifeste `requireAdministrator` ? → plutôt `asInvoker` + bouton « Relancer en administrateur », et en mode non-admin une collecte partielle clairement signalée (pas de Security.evtx, pas de Prefetch, pas d'Amcache). Activer `SeDebugPrivilege` et `SeBackupPrivilege` au démarrage.
- **Parcours GUI** : 1) Dossier (n°, opérateur, motif) → 2) Destination (refus du volume système sauf forçage explicite) → 3) Profil (Rapide ~30 s / Complet) → 4) Progression par palier avec compteur → 5) Résultat : empreinte finale en gros, bouton « Imprimer la fiche », aperçu de la timeline.

### 5.2 Cibles

- Windows 10 / 11, Server 2016 → 2025.
- `amd64` et `arm64` (comme Rodage). Pas de 32 bits.
- Compilation croisée depuis la VPS Oracle (`wails build -platform windows/amd64,windows/arm64`), **tests sur VM Windows** obligatoires (la VPS ne peut pas exécuter le binaire).

---

## 6. Risques et garde-fous

| Risque | Parade |
|---|---|
| Faux positif antivirus / EDR (énumération de process, lecture NTFS brute, accès aux ruches) | Signature de code dès que possible, empreintes publiées à chaque release, doc « ajouter une exclusion », pas d'accès à LSASS |
| Contamination de la machine | Sortie hors volume système, WebView2 redirigé, section « Empreinte de Scellé » dans le manifeste |
| Collecte trop lente | Profil Rapide, cache des hash, délai max par collecteur, mesure du temps par collecteur dans le journal |
| Archive contenant des données personnelles (historique, DNS, comptes) | Chiffrement obligatoire, avertissement dans la GUI, aucun envoi automatique |
| Mauvaise interprétation (Shimcache ≠ exécution, 4688 absent ≠ rien exécuté) | Colonne `fiabilité_horodatage` + encarts « ce que cet artefact prouve / ne prouve pas » dans la timeline |
| Horloge de la machine fausse | Relever l'heure système et l'uptime, champ « heure de référence » saisi par l'opérateur |

---

## 7. Hors périmètre v1

- Dump mémoire complet, image disque, copie de la MFT entière.
- Scan YARA / IOC (candidat v2, avec règles fournies par l'utilisateur).
- Collecte à distance orchestrée sur plusieurs machines.
- Analyse automatique « verdict compromis / sain ».
- Linux / macOS.

---

## 8. Feuille de route

| Phase | Contenu | Critère de fin |
|---|---|---|
| **0 — Socle** | Dépôt, CI, interface `Collector`, `Sink` hachant, journal chaîné, manifeste, CLI | `scelle collect` produit une archive vérifiable avec 1 collecteur factice |
| **1 — Volatil** | Processus, arbre, DLL, signatures, réseau, DNS, contexte système | Collecte < 20 s sur un poste standard |
| **2 — Persistance** | Registre vivant, tâches, services, WMI, démarrage, navigateurs | Détecte les persistances d'un jeu de test Atomic Red Team |
| **3 — Historique** | Lecture NTFS brute, parseur regf, Prefetch, Amcache, Shimcache, journaux | Résultats concordants avec PECmd / AmcacheParser / AppCompatCacheParser |
| **4 — Scellement** | Chiffrement age, signature Ed25519, fiche de scellé, `scelle verify` | Toute altération d'un octet est détectée |
| **5 — Timeline** | Normalisation, HTML autonome, CSV | Lisible par un non-spécialiste, ouvrable dans Timeline Explorer |
| **6 — GUI Wails** | Parcours 5 écrans, WebView2 redirigé, relance admin | Aucune écriture dans `%APPDATA%` vérifiée par Procmon |
| **7 — Release** | Docs FR/EN, signatures, empreintes publiées, v1.0 | |

---

## 9. Conventions (alignées sur la famille)

- Go, Wails, GPL-3.0, français + anglais, dépôt public `maxb1906/scelle`.
- Développement lancé par Claude en tmux sur la VPS Oracle.
- Mutualisation possible : lecture NTFS brute avec **Cadastre**, contrôle de la stratégie d'audit avec **Aplomb**, stack front avec **Tamis**.

---

## 10. Questions ouvertes

1. Chiffrement : age avec clé publique de l'analyste (recommandé) ou mot de passe ?
2. Ajouter dès la v1 les événements proposés (1102, 4698, 4720, 4104, Sysmon) ou s'en tenir aux quatre IDs initiaux ?
3. Minidump opt-in des processus suspects : v2, ou jamais ?
4. Mode non-admin : collecte partielle autorisée, ou refus net ?
5. Signature de code : budget pour un certificat, ou distribution non signée au début ?

### Décisions (2026-11-26)

1. **Chiffrement** : age avec clé publique de l'analyste (trousse `scelle.json` à côté de l'exe), mot de passe age (scrypt) en repli si aucune clé n'est configurée.
2. **Événements** : liste étendue dès la v1 (4624, 4625, 4688, 7045, 4672, 4698, 4720, 4732, 1102, 104, 4104, Sysmon 1/3/11/13 si présent).
3. **Minidumps** : reportés en v2 (opt-in, processus suspects seulement, LSASS exclu).
4. **Mode non-admin** : collecte partielle autorisée, clairement signalée (manifeste, fiche, GUI) ; bouton « Relancer en administrateur ».
5. **Signature de code** : prévue ; script de release avec étape de signature (osslsigncode / signtool) alimentée par un certificat, distribution non signée tant que le certificat n'est pas disponible.
