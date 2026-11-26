# Artefacts: what they prove and do not prove

| Source | Proves | Does not prove | Timestamp |
|---|---|---|---|
| `processus` | Process running at collection time | How the binary arrived; the original launcher if the parent is gone | Process creation |
| `reseau` | Live connection tied to a PID | Connections closed just before | TCP connection open time |
| `dns` | Name recently resolved | Which process; when | Observed at collection (remaining TTL) |
| `prefetch` | Execution, last 8 run times, count | Success, user | Real execution time |
| `amcache` | Presence/installation, SHA-1 | Execution by itself | Key LastWrite |
| `shimcache` | File seen by the system | **Execution (Windows 10/11)** | Modification time of the listed file |
| `evenements` | Event logged by Windows | Absence means nothing (auditing off, log rotated or cleared) | Event time |
| `services` | Current service configuration | Exact install date | Key LastWrite |
| `taches` | Task, action, triggers | Registration date (declarative) | TaskCache creation, else declared date |
| `registre` | Persistence entry present | Per-value date | Parent key LastWrite |
| `demarrage` | File launched at logon | Reliable dates (timestomping) | File modification |
| `wmi` | Permanent subscription present | — | None |
| `navigateur` | Installed extension, permissions, source | — | Browser-declared install date |

Markings ("suspect", "à vérifier", "info") are triage hints, never verdicts. Rules live in
`internal/heuristics/rules.json`.
