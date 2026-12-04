# Recette des ajouts « pistes » (lot etabli) — à faire en plus de `recette-vm.md`

## Version Linux (VM Debian 12 et Ubuntu 24.04, amd64 ; Raspberry Pi OS ou Ubuntu arm64)
| # | Cas | Attendu |
|---|---|---|
| 1 | `sudo scelle-linux-amd64 collect --out /media/usb … --recipient age1…` | archive, fiche, `verify` OK ; aucune écriture hors `--out` (`find / -newer` avant/après) |
| 2 | Sans sudo | collecte partielle signalée (code 4), sockets d'autres utilisateurs sans PID |
| 3 | `nc -lvp 4444` lancé depuis `/tmp` puis binaire supprimé | processus marqué suspect (exe supprimé + /tmp), SHA-256 lu via `/proc/<pid>/exe` |
| 4 | Ligne cron `curl … | sh`, clé ajoutée à `authorized_keys`, `/etc/ld.so.preload` rempli | trois éléments suspects dans la timeline |
| 5 | 30 échecs SSH puis succès depuis la même IP | événements « échec » regroupés, succès marqué suspect |
| 6 | Système sans `/var/log/auth.log` (journald seul, RHEL/Fedora `secure`) | lacune journald signalée ; `secure` lu sur RHEL |
| 7 | Heure de démarrage des processus (USER_HZ=100) | cohérente avec `ps -o lstart` |
| 8 | Archive ouverte sous Windows (`scelle verify`/`extract`) | identique à une archive Windows |

## Collecte du parc (console Établi, profil `collecte-parc`)
| # | Cas | Attendu |
|---|---|---|
| 9 | 3 VM Windows du domaine, WinRM, destinataires age dans la configuration de la console | une archive scellée par poste, confirmation « forensic distant » demandée |
| 10 | Un poste éteint | les autres aboutissent, échec isolé dans la synthèse |
