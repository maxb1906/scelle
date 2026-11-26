# Development

## Layout

```
main.go, cli.go          entry point: GUI without arguments, CLI otherwise (collect, verify, extract, keygen)
app.go, gui.go           Wails bindings, WebView2 data folder (never the system volume), WebView2 presence check
internal/seal            Sink (hash + journal), spill buffer (age-encrypted temp), chained journal, manifest,
                         Ed25519, age encryption, verify/extract
internal/collect         Collector interface, tier runner (parallel within a tier, per-collector deadline)
internal/collect/<x>     one package per artefact; *_windows.go for OS code, pure parsing elsewhere
internal/collect/persist shared persistence logic (command → image resolution, evaluation, LNK, task XML)
internal/collect/fileinfo  per-path SHA-256 + Authenticode/catalog cache (WinVerifyTrust cache-only)
internal/heuristics      marking rules (rules.json, embedded)
internal/regf            offline hive parser;  internal/regf/regftest builds test hives
internal/regview         same API over the live registry and offline hives
internal/ntfs            raw NTFS reader (MFT, runs, attribute lists, $I30), live \\.\C: on Windows
internal/wmi             read-only WQL via go-ole
internal/timeline        normalised event, self-contained HTML, CSV
internal/report          sealing sheet
internal/engine          orchestration shared by CLI and GUI
frontend/                Svelte 5 + TypeScript (5 screens)
```

## Rules for collectors

- Implement `collect.Collector`, call `collect.Register` in `init()`, add the package to `internal/collect/all`.
- Write only through the `seal.Sink` (`WriteJSON`, `Create`, `CopyFile`, `CopyFrom`, `TempPath` + `Ingest`).
  Never `os.WriteFile`.
- Open registry keys with `win.OpenKey` (KEY_READ only) and files with `seal.OpenReadOnly`.
- Return an error only when nothing useful was collected; otherwise log sub-errors with `out.Log` and continue.
- Emit timeline events with an honest `Reliability`.
- Append a reason to `collect.KeyPartial` when rights are missing.

## Dependencies

| Module | Why |
|---|---|
| `golang.org/x/sys/windows` | Windows API |
| `golang.org/x/term` | masked passphrase prompt |
| `filippo.io/age` | archive encryption (decision 2026-11-26) |
| `github.com/go-ole/go-ole` | WMI (DNS cache, WMI subscriptions); already required by Wails |
| `github.com/wailsapp/go-webview2` | detect the WebView2 runtime without downloading; already required by Wails |
| `github.com/wailsapp/wails/v2` | GUI |

## Tests

```
go test ./...
GOOS=windows GOARCH=amd64 go vet ./... && GOOS=windows GOARCH=arm64 go vet ./...
(cd frontend && npx svelte-check)
```

Fixtures:
- `internal/ntfs/testdata/volume.raw.gz`: 16 MiB NTFS image built with
  `mkntfs -F -Q -s 512 -c 4096` then `ntfscp` (small resident file, 50 KB file, 80 filler files so that the root
  index uses `INDEX_ALLOCATION`, and a 3 MiB file). The expected SHA-256 values are in `ntfs_test.go`.
- Hives are built in tests with `internal/regf/regftest`.
- Prefetch MAM streams are produced by a literal-only Xpress Huffman encoder in `xpress_test.go`.

Real-data validation (PECmd, AmcacheParser, AppCompatCacheParser) is done on the Windows VM, see `recette-vm.md`.
