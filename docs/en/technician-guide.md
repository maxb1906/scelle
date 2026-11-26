# Technician guide (first responder)

Scellé captures the volatile state of a suspicious Windows computer in under a minute, without altering it.

## 1. Prepare the USB key

```
E:\
├── scelle.exe        (scelle-amd64.exe renamed; scelle-arm64.exe for ARM PCs)
└── scelle.json       (the "kit" provided by the analyst)
```

- **With `scelle.json`**, the archive is encrypted for the analyst. You cannot read it back, by design.
- **Without it**, Scellé asks for a passphrase (12 characters minimum). Send it to the analyst through another
  channel (phone call, text message).
- Check the `scelle.exe` hash against the published `SHA256SUMS`.

## 2. On the suspicious computer

- **Do not shut down or reboot**: connections, processes and the DNS cache would be lost.
- **Do not run an antivirus scan or any "clean-up"** before collecting.
- Unplug the network only if your policy requires it. If possible, collect first.
- Run `scelle.exe` **from the USB key**; do not copy it to the desktop.

## 3. Graphical interface

1. **Case**: case number, operator, reason. The **reference time** is optional but recommended: type the time shown
   by your phone and click "Valider maintenant" exactly when it is displayed; Scellé then measures the clock offset.
2. **Destination**: pick the USB key. The system volume (C:) is refused unless explicitly forced, and forcing it is
   recorded in the manifest.
3. **Profile**:
   - *Rapide* (about 30 s).
   - *Complet* (a few minutes): also hashes every loaded DLL and copies raw hives.
4. **Collection**: progress by volatility tier. An error on one artefact does not stop the collection.
5. **Result**: the archive SHA-256 is displayed in large type. Click **Imprimer la fiche** (print the sealing sheet),
   sign it, and fill in the chain of custody at every hand-over.

Without administrator rights, click **Relancer en administrateur**. A non-admin collection is possible but partial:
no Security log, Prefetch, Amcache, WMI subscriptions or other users' hives. It is flagged as partial everywhere.

The WebView2 profile of the GUI is written **to the USB key** (`scelle-webview\`), never to the user profile, and
is deleted when the GUI closes. If WebView2 is missing (common on Windows Server), Scellé says so and suggests the
CLI. **It never downloads anything.**

## 4. Command line (servers, PsExec, EDR, GPO)

`scelle.exe` is a GUI-subsystem program. From `cmd.exe`, run it with `start /wait`:

```bat
start /wait E:\scelle.exe collect --out E:\ --case 2026-042 --operator "J. Doe" --reason "AV alert" --ref-time 2026-11-26T15:03:00+01:00
```

```powershell
Start-Process -Wait -NoNewWindow E:\scelle.exe -ArgumentList 'collect','--out','E:\','--case','2026-042'
```

Options: `--profile complet`, `--window 24h|48h|7d|all`, `--passphrase` (prompt, or `SCELLE_PASSPHRASE`),
`--recipient age1…`, `--json`.

Exit codes: `0` success, `1` error, `2` partial collection (archive produced), `3` verification failed.

## 5. Output

```
SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>.scelle       encrypted archive (age)
SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>.sha256       archive hash (plain text)
SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>_fiche.html   printable sealing sheet (metadata only)
```

## 6. Antivirus / EDR

Process enumeration, raw NTFS reads and hive access may trigger an EDR. Verify the binary hash. If needed, ask for a
temporary exclusion **by hash**, not by path. Do not disable the EDR: its logs are evidence too.
