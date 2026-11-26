# Changelog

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
