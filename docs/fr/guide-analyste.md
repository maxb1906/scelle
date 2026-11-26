# Guide de l'analyste

## 1. Créer une trousse

```
scelle keygen --out trousse-acme --label "Client ACME"
```

- `scelle.json` : destinataire age (clé publique) et clé de signature Ed25519. À placer à côté de `scelle.exe` sur la
  clé du technicien.
- `analyste.agekey` : votre clé privée. **Ne jamais la copier sur la clé de collecte.**

La clé de signature prouve que l'archive a été produite avec cette trousse. Sans trousse, Scellé signe avec une clé
éphémère dont l'identifiant est imprimé sur la fiche : c'est alors la fiche qui fait foi.

## 2. Vérifier et ouvrir

```
scelle verify  SCELLE_PC01_20261126-140312Z.scelle --identity analyste.agekey [--signer <clé publique base64>]
scelle extract SCELLE_PC01_20261126-140312Z.scelle --identity analyste.agekey --out dossier-vide
```

`verify` contrôle successivement :
1. **Déchiffrement** age authentifié : toute modification d'un octet fait échouer le déchiffrement.
2. **Empreinte** de l'archive par rapport au fichier `.sha256`, et à reporter à la main sur la fiche.
3. **Signature** Ed25519 du manifeste (`--signer` permet d'imposer la clé de votre trousse).
4. **Fichiers** : chaque fichier doit correspondre au manifeste (SHA-256 et taille), et rien ne doit être en trop.
5. **Journal chaîné** : chaque ligne contient le hash de la précédente. Une ligne supprimée ou modifiée casse la chaîne.

Avec un mot de passe : `--passphrase` (saisie masquée) ou la variable `SCELLE_PASSPHRASE`. L'archive est un tar
chiffré avec age standard : `age -d -i analyste.agekey archive.scelle | tar x` fonctionne aussi, mais sans les
contrôles ci-dessus.

## 3. Contenu de l'archive

```
manifest.json          inventaire : SHA-256, taille, horodatage, collecteur de chaque fichier ; métadonnées du dossier,
                       de la machine, de l'outil ; statut de chaque collecteur ; « scelle_footprint »
manifest.json.sig      signature Ed25519 du manifeste
journal.jsonl          journal d'actions chaîné ({"entry":{…},"hash":"…"})
fiche-scelle.html      fiche (copie scellée, sans l'empreinte finale de l'archive)
timeline.html          timeline autonome (filtres, zoom, liens vers le brut)
timeline.csv           fenêtre choisie (48 h par défaut) — compatible Timeline Explorer
timeline-complete.csv  tous les événements horodatés
systeme/  reseau/  processus/  dns/  persistance/  execution/  evenements/  navigateurs/   JSON normalisés
brut/                  .pf, .evtx filtrés, XML des tâches, manifestes d'extensions, AppCompatCache, (profil complet :) ruches et Amcache.hve
```

## 4. Lire la timeline

Ouvrez `timeline.html` dans un navigateur (aucune ressource externe). Elle permet :
- de filtrer par texte, marquage et source ;
- de régler la fenêtre (6 h, 24 h, 48 h, 7 j, tout) ou de glisser sur l'histogramme pour zoomer ;
- d'ouvrir l'artefact brut d'une ligne (lien « brut »).

La colonne *fiabilité de l'horodatage* indique ce que la date prouve réellement : date d'exécution, LastWrite de
clé, date de fichier, état observé à la collecte, etc. Lire aussi [artefacts.md](artefacts.md).

Dans Timeline Explorer (Eric Zimmerman), ouvrez `timeline.csv` ou `timeline-complete.csv` : l'en-tête est standard et
les dates sont en ISO 8601 UTC.

## 5. Points d'attention

- **Horloge** : comparez `host.clock_offset_seconds` (manifeste) à l'heure de référence saisie par le technicien.
- **4688 absent ≠ rien exécuté** : `systeme/audit.json` indique si l'audit de création de processus était actif.
- **Shimcache** : présence d'un fichier, pas une exécution (Windows 10/11). La copie du registre n'est écrite qu'à
  l'arrêt : les entrées du démarrage en cours manquent.
- **Ruches « dirty »** : les journaux de transactions (.LOG1/.LOG2) ne sont pas rejoués. Les entrées très récentes
  peuvent manquer (signalé dans le journal). En profil complet, les .LOG sont copiés dans `brut/`.
- **Collecte partielle** : voir `collection.partial_reasons` et le statut de chaque collecteur dans le manifeste.
