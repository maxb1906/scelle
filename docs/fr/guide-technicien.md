# Guide du technicien (premier intervenant)

Scellé fige l'état d'un poste Windows suspect en moins d'une minute, sans l'altérer. Ce guide explique comment
préparer la clé USB, lancer la collecte et remettre l'archive.

## 1. Préparer la clé USB

Copier sur une clé USB (ou un disque externe) :

```
E:\
├── scelle.exe        (scelle-amd64.exe renommé ; scelle-arm64.exe pour les PC ARM)
└── scelle.json       (la « trousse » fournie par l'analyste)
```

- **Avec `scelle.json`**, l'archive est chiffrée pour l'analyste : vous ne pourrez pas la relire, et c'est voulu.
- **Sans `scelle.json`**, Scellé demande un mot de passe (12 caractères minimum). Transmettez-le à l'analyste par un
  autre canal que l'archive (téléphone, SMS).
- Vérifiez l'empreinte de `scelle.exe` par rapport au fichier `SHA256SUMS` publié avec la version.

## 2. Sur le poste suspect : ce qu'il faut faire, et ne pas faire

- **Ne pas éteindre** le poste ni le redémarrer : les connexions, les processus et le cache DNS disparaîtraient.
- **Ne pas lancer d'antivirus** ni de « nettoyage » avant la collecte.
- **Débrancher le réseau** seulement si la politique de l'entreprise l'exige. Scellé n'a pas besoin du réseau, mais
  débrancher fait disparaître des connexions utiles. Si possible, collecter d'abord.
- Brancher la clé et lancer `scelle.exe` **depuis la clé**, sans le copier sur le bureau.

## 3. Interface graphique

1. **Dossier** : n° de dossier, opérateur, motif. L'**heure de référence** est facultative mais recommandée. Saisissez
   l'heure affichée par votre téléphone, puis cliquez « Valider maintenant » à l'instant exact où elle s'affiche :
   Scellé mesure ainsi le décalage de l'horloge du poste.
2. **Destination** : choisir la clé USB. Le volume système (C:) est refusé, sauf forçage explicite consigné dans
   le manifeste.
3. **Profil** :
   - *Rapide* (environ 30 s) pour le cas courant.
   - *Complet* (quelques minutes) : hache aussi chaque DLL chargée et copie les ruches brutes.
4. **Collecte** : progression par palier. Une erreur sur un artefact n'arrête pas la collecte.
5. **Résultat** : l'empreinte SHA-256 de l'archive s'affiche en grand. Cliquez sur **Imprimer la fiche**, signez-la
   et remplissez la chaîne de traçabilité à chaque remise.

### Sans droits administrateur

Si le bandeau « Collecte partielle » apparaît, cliquez sur **Relancer en administrateur** (fenêtre UAC). Sans droits,
la collecte reste possible, mais il manque notamment le journal Security, le Prefetch, l'Amcache, les abonnements WMI
et les ruches des autres utilisateurs. Elle est alors marquée « partielle » partout : manifeste, fiche, timeline.

### WebView2

L'interface utilise WebView2. Ses données temporaires sont écrites **sur la clé** (`scelle-webview\`), jamais dans
le profil de l'utilisateur, et sont supprimées à la fermeture. Si WebView2 est absent (fréquent sur Windows
Server), Scellé l'indique et propose la ligne de commande. **Il ne télécharge rien.**

## 4. Ligne de commande (serveurs, PsExec, EDR, GPO)

`scelle.exe` est un programme graphique. Depuis `cmd.exe`, lancez-le avec `start /wait` pour que l'invite attende la
fin de la collecte :

```bat
start /wait E:\scelle.exe collect --out E:\ --case 2026-042 --operator "M. Dupont" --reason "alerte AV" --ref-time 2026-11-26T15:03:00+01:00
echo %ERRORLEVEL%
```

PowerShell :

```powershell
Start-Process -Wait -NoNewWindow E:\scelle.exe -ArgumentList 'collect','--out','E:\','--case','2026-042'
```

Options utiles : `--profile complet`, `--window 24h|48h|7d|all`, `--passphrase` (mot de passe saisi au clavier, ou
variable `SCELLE_PASSPHRASE`), `--recipient age1…` (au lieu de la trousse), `--json`.

Codes de sortie : `0` succès, `1` erreur, `2` collecte partielle (archive produite), `3` vérification échouée.

## 5. Ce qui est produit sur la clé

```
SCELLE_<MACHINE>_<AAAAMMJJ-HHMMSSZ>.scelle       archive chiffrée (age)
SCELLE_<MACHINE>_<AAAAMMJJ-HHMMSSZ>.sha256       empreinte de l'archive (en clair)
SCELLE_<MACHINE>_<AAAAMMJJ-HHMMSSZ>_fiche.html   fiche de scellé à imprimer (métadonnées uniquement)
```

Remettez la clé, ou ces trois fichiers, à l'analyste avec la fiche signée. **N'envoyez pas l'archive par messagerie
grand public.**

## 6. Antivirus et EDR

Scellé énumère les processus, lit le volume NTFS en brut et ouvre des ruches : un EDR peut le signaler.
- Vérifiez l'empreinte du binaire (`SHA256SUMS`) ; si une version signée est publiée, vérifiez sa signature.
- Si nécessaire, demandez une exclusion temporaire **par empreinte** (pas par chemin) pour `scelle.exe`.
- Ne désactivez pas l'EDR : ses propres journaux sont aussi des preuves.
