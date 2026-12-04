# Changelog

## Unreleased — suites reorganisation (`reorg` branch)

- Scellé moves to the **Établi** intervention suite (repository unchanged).
- Suite contract **v2** (`github.com/maxb1906/socle/v2`): `result.json` v2 (journal, ticket), FR/NL/EN texts.
- **Linux version (CLI only)**, linux/amd64 and linux/arm64 (`make linux`): system (os-release, kernel, uptime,
  utmp sessions), network (`/proc/net/tcp*`/`udp*` with owning PID via socket inodes, ARP, routes, interfaces, hosts,
  resolv.conf), processes (`/proc/<pid>`: PPID, user, command line, exe incl. deleted images, SHA-256, start time),
  Linux persistence (cron, systemd units outside packages, rc.local, ld.so.preload, authorized_keys, shell profiles,
  kernel modules) and logs (auth/secure/syslog/messages/audit/wtmp/btmp copied, SSH/sudo/account events in the
  timeline, shell histories). Linux heuristics: deleted or /tmp-hosted executables, `curl|wget … | sh`, reverse
  shells, non-empty ld.so.preload, SSH key changed in the window. journald binary files: gap in v1. Collectors read
  below `SCELLE_PROCROOT` for fixture tests. The GUI is Windows-only (`gui.go`, `app.go` tagged `windows`).
- **CLI exit codes aligned on contract v2** (breaking for scripts): 0 success, 2 verification failed
  (was 3), 3 execution error (was 1), 4 partial collection (was 2), 7 usage error (was 1).

## 1.0.0 — 2026-11-26

First complete version (phases 0 to 7 of `docs/cadrage.md`).

- Sealing: SHA-256 for every file, hash-chained journal, manifest, Ed25519 signature (kit or ephemeral key),
  age encryption (analyst public key, passphrase fallback), `.sha256` sidecar, printable sealing sheet,
  `scelle verify` / `extract` / `keygen`.
- Collectors, by volatility: system and network; processes (tree, DLLs, hashes, offline signatures); DNS cache;
  persistence (registry incl. offline NTUSER.DAT, services, scheduled tasks with hidden-task detection, WMI,
  Startup folders, browser extensions); Prefetch, Amcache (raw NTFS), Shimcache; event logs (extended list,
  filtered .evtx + JSON).
- Heuristics: triage markings (embedded JSON rules).
- Timeline: self-contained HTML (filters, zoom, raw links) and Timeline Explorer CSV.
- GUI: five-step Wails flow, WebView2 data on the external media, UAC relaunch, no download of WebView2.
- Release script with optional Authenticode signing (osslsigncode).
