# Analyst guide

## 1. Create a kit

```
scelle keygen --out kit-acme --label "ACME"
```

- `scelle.json`: age recipient (public key) and Ed25519 signing key. It goes next to `scelle.exe` on the collection
  key.
- `analyste.agekey`: your private key. **Never copy it to the collection key.**

Without a kit, Scellé signs with an ephemeral key whose fingerprint is printed on the sealing sheet: the sheet is
then the reference.

## 2. Verify and open

```
scelle verify  archive.scelle --identity analyste.agekey [--signer <base64 public key>]
scelle extract archive.scelle --identity analyste.agekey --out empty-folder
```

`verify` checks, in order:
1. Authenticated age decryption: any modified byte breaks it.
2. The archive hash against the `.sha256` file, and the hash written on the sheet.
3. The Ed25519 signature of the manifest.
4. Every file against the manifest (SHA-256 and size), and that no extra file is present.
5. The hash chain of the journal: a removed or modified line breaks the chain.

The archive is a standard age-encrypted tar, so `age -d -i key archive.scelle | tar x` also works, but without the
checks above.

## 3. Archive layout

See the French guide for the full tree. In short: `manifest.json` (+ `.sig`), `journal.jsonl`,
`fiche-scelle.html`, `timeline.html`, `timeline.csv` (selected window), `timeline-complete.csv`, normalised JSON per
artefact family, and `brut/` (raw .pf, filtered .evtx, task XML, extension manifests, AppCompatCache, and in the
full profile the hives and Amcache.hve).

## 4. Timeline

`timeline.html` is self-contained: no network access is needed. It offers text, marking and source filters,
6 h / 24 h / 48 h / 7 d / all windows, drag-to-zoom on the histogram, and links to raw artefacts. The *timestamp
reliability* column says what each date actually proves. The CSV files open in Timeline Explorer.

## 5. Caveats

- Compare `host.clock_offset_seconds` with the operator reference time.
- A missing 4688 does not mean nothing ran: check `systeme/audit.json`.
- Shimcache proves presence, not execution (Windows 10/11). Entries from the current boot are missing, because the
  registry copy is written at shutdown.
- Dirty hives: transaction logs are not replayed.
