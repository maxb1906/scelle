# Recette sur VM Windows

La devbox ne peut pas exécuter le binaire. Ces vérifications se font sur une VM Windows 10/11, plus un Windows
Server sans WebView2, avec `scelle-amd64.exe` (et `scelle-arm64.exe` sur une VM ARM si possible). Cocher au fur et
à mesure.

## Préparation

- [ ] VM avec un second disque ou une clé USB virtuelle (E:) ; Sysinternals Procmon, PECmd, AmcacheParser,
      AppCompatCacheParser, Timeline Explorer.
- [ ] Sur la devbox : `scelle keygen --out trousse` ; copier `scelle.exe` + `trousse/scelle.json` sur E:.

## Phase 0 / 4 : scellement

- [ ] `start /wait E:\scelle.exe collect --out E:\ --case T1` → code 0 ou 2 ; 3 fichiers produits
      (.scelle, .sha256, _fiche.html) ; aucun `.scelle-tmp-*` ni `.part` restant.
- [ ] Sur la devbox : `scelle verify <archive> --identity trousse/analyste.agekey` → 5 contrôles OK.
- [ ] Modifier un octet de l'archive (éditeur hexadécimal) → `verify` échoue (code 3).
- [ ] Mode mot de passe (renommer `scelle.json`) : `--passphrase` en console, puis vérification avec `--passphrase`.
- [ ] Sortie sur C: refusée ; `--force-system-volume` accepté et mentionné dans `scelle_footprint`.

## Phase 1 : volatil (objectif < 20 s, profil rapide, poste standard)

- [ ] Durée affichée < 20 s pour réseau + processus + DNS (voir `duration_ms` dans le manifeste).
- [ ] `reseau/connexions.json` : comparer à `netstat -ano` (PID, états, IPv6) ; `created_at` renseigné pour TCP.
- [ ] `processus/processus.json` : lignes de commande, utilisateurs, intégrité, heures de création ; `lsass.exe`
      présent avec la note « LSASS exclu » et **aucun handle ouvert** : dans Procmon, filtre Process Name = scelle.exe
      et Operation = Process Open sur lsass, aucun résultat.
- [ ] `processus/arbre.txt` cohérent avec Process Explorer.
- [ ] Signatures : `notepad.exe` et `ntdll.dll` valides (catalogue), un exe non signé de test → `non_signe`.
      Aucune connexion réseau sortante pendant la collecte (Procmon, filtre Network, ou TCPView).
- [ ] `dns/cache.json` cohérent avec `ipconfig /displaydns`.
- [ ] `systeme/audit.json` cohérent avec `auditpol /get /category:*`.

## Phase 2 : persistance (Atomic Red Team)

Exécuter puis collecter : T1547.001 (Run key), T1053.005 (tâche planifiée), T1543.003 (service),
T1546.003 (WMI subscription), T1546.012 (IFEO), T1547.004 (Winlogon), T1547.001 (dossier Démarrage), tâche cachée
(suppression de la valeur SD dans TaskCache\Tree).
- [ ] Chaque persistance apparaît dans `persistance/*.json` et la timeline, marquée « suspect » ou « à vérifier ».
- [ ] Profil d'un utilisateur déconnecté : sa clé Run est lue depuis `NTUSER.DAT` (journal : `read via ntfs_brut`).
- [ ] Extensions Chrome/Edge/Firefox listées ; une extension décompressée (mode développeur) → « à vérifier ».

## Phase 3 : historique

- [ ] Prefetch : comparer `execution/prefetch.json` à `PECmd -d C:\Windows\Prefetch` (nom, compteur, 8 dates).
- [ ] Amcache : lu via `ntfs_brut` ; comparer avec AmcacheParser (chemins, SHA-1).
- [ ] Shimcache : comparer avec AppCompatCacheParser (ordre, chemins, dates).
- [ ] Événements : `evenements/*.json` et `brut/evenements/*.evtx` présents ; ouvrir le .evtx dans l'Observateur
      d'événements ; si `EvtExportLog` échoue sur la clé USB, l'erreur est dans le journal (à me signaler).
- [ ] Effacer le journal Security (`wevtutil cl Security`) puis collecter → 1102 marqué « suspect ».

## Phase 5 : timeline

- [ ] `timeline.html` s'ouvre hors ligne : filtres, fenêtres 6 h/24 h/48 h/7 j/tout, zoom par glisser, liens « brut ».
- [ ] `timeline.csv` s'ouvre dans Timeline Explorer (dates reconnues).
- [ ] Lisible par un non-spécialiste (relecture par un technicien).

## Phase 6 : interface graphique

- [ ] Double-clic sur E:\scelle.exe → 5 écrans ; bandeau non-admin, puis « Relancer en administrateur » (UAC).
- [ ] **Procmon** : filtre Process Name = scelle.exe et msedgewebview2.exe, Operation = WriteFile/CreateFile
      (écriture), RegSetValue, RegCreateKey :
      - aucune écriture sous `%APPDATA%`, `%LOCALAPPDATA%` ni ailleurs sur C: (hors Prefetch créé par Windows) ;
      - aucune écriture registre par scelle.exe ;
      - les données WebView2 sont sous `E:\scelle-webview\<pid>` et supprimées à la fermeture.
- [ ] Bouton « Imprimer la fiche » → aperçu et impression (PDF) correcte.
- [ ] Annuler pendant la collecte → aucune archive produite.
- [ ] Windows Server sans WebView2 : message clair, aucun téléchargement, la CLI fonctionne.

## À me remonter

Le manifeste et le journal (ils ne contiennent pas d'artefacts), les captures de Procmon, et tout écart avec les
outils de référence.

## Langues de l'interface (réorganisation des suites, 2026-12)

- [ ] Boutons FR / NL / EN : chaque écran (dossier, destination, profil, collecte, résultat) et la fiche de scellé changent de langue ; choix conservé au relancement.
- [ ] Windows en néerlandais (ou anglais) sans choix mémorisé : l'interface démarre dans cette langue.
- [ ] Le choix de langue n'écrit rien sur le volume système (stockage WebView2 dans le dossier de sortie, règle d'origine).
