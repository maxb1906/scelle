package seal

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

// Check is one verification step.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// VerifyReport summarises an archive verification.
type VerifyReport struct {
	Archive       string    `json:"archive"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	Checks        []Check   `json:"checks"`
	Manifest      *Manifest `json:"-"`
	SignerID      string    `json:"signer_id,omitempty"`
	OK            bool      `json:"ok"`
}

func (r *VerifyReport) add(name string, ok bool, detail string) {
	r.Checks = append(r.Checks, Check{name, ok, detail})
}

// VerifyOptions tunes verification.
type VerifyOptions struct {
	Identities []age.Identity
	// TrustedSigner is an optional base64 Ed25519 public key to pin.
	TrustedSigner string
	// ExtractTo, when set, writes the decrypted files to this folder.
	ExtractTo string
}

type hashingReader struct {
	r io.Reader
	h io.Writer
}

func (h hashingReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.h.Write(p[:n])
	return n, err
}

// Verify decrypts the archive, recomputes all hashes and checks the journal chain and signature.
func Verify(archive string, opt VerifyOptions) (*VerifyReport, error) {
	rep := &VerifyReport{Archive: archive}
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	outer := sha256.New()
	dec, err := age.Decrypt(bufio.NewReaderSize(hashingReader{f, outer}, 1<<20), opt.Identities...)
	if err != nil {
		rep.add("decrypt", false, err.Error())
		return rep, nil
	}

	type got struct {
		sum  string
		size int64
	}
	seen := map[string]got{}
	var order []string
	var manifestRaw, sigRaw, journalRaw []byte
	tr := tar.NewReader(dec)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			rep.add("decrypt", false, "archive stream corrupted: "+err.Error())
			return rep, nil
		}
		name, err := CleanName(hdr.Name)
		if err != nil || name != hdr.Name || hdr.Typeflag != tar.TypeReg {
			rep.add("paths", false, fmt.Sprintf("unexpected entry %q", hdr.Name))
			continue
		}
		h := sha256.New()
		var keep *bytes.Buffer
		if name == ManifestPath || name == SignaturePath || name == JournalPath {
			keep = &bytes.Buffer{}
		}
		var w io.Writer = h
		var outFile *os.File
		if opt.ExtractTo != "" {
			dst := filepath.Join(opt.ExtractTo, filepath.FromSlash(name))
			if !strings.HasPrefix(dst, filepath.Clean(opt.ExtractTo)+string(os.PathSeparator)) {
				rep.add("paths", false, "path escapes extraction folder: "+name)
				continue
			}
			os.MkdirAll(filepath.Dir(dst), 0o700)
			outFile, err = os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			w = io.MultiWriter(h, outFile)
		}
		if keep != nil {
			w = io.MultiWriter(w, keep)
		}
		n, err := io.Copy(w, tr)
		if outFile != nil {
			outFile.Close()
		}
		if err != nil {
			rep.add("decrypt", false, fmt.Sprintf("%s: %v (archive altered or truncated)", name, err))
			return rep, nil
		}
		if _, dup := seen[name]; dup {
			rep.add("paths", false, "duplicate entry "+name)
		}
		seen[name] = got{hex.EncodeToString(h.Sum(nil)), n}
		order = append(order, name)
		switch name {
		case ManifestPath:
			manifestRaw = keep.Bytes()
		case SignaturePath:
			sigRaw = keep.Bytes()
		case JournalPath:
			journalRaw = keep.Bytes()
		}
	}
	// Drain so the authentication tag of the last chunk is checked and the outer hash is complete.
	if _, err := io.Copy(io.Discard, dec); err != nil {
		rep.add("decrypt", false, "trailing data: "+err.Error())
		return rep, nil
	}
	io.Copy(outer, f)
	rep.ArchiveSHA256 = hex.EncodeToString(outer.Sum(nil))
	rep.add("decrypt", true, fmt.Sprintf("age authenticated decryption, %d entries", len(order)))

	// Sidecar hash.
	side := strings.TrimSuffix(archive, ".scelle") + ".sha256"
	if b, err := os.ReadFile(side); err == nil {
		want := strings.Fields(string(b))
		ok := len(want) > 0 && strings.EqualFold(want[0], rep.ArchiveSHA256)
		rep.add("sidecar", ok, side)
	} else {
		rep.add("sidecar", true, "no .sha256 file next to the archive (skipped); archive SHA-256 = "+rep.ArchiveSHA256)
	}

	if manifestRaw == nil {
		rep.add("manifest", false, "manifest.json missing")
		return rep.finish(), nil
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		rep.add("manifest", false, err.Error())
		return rep.finish(), nil
	}
	rep.Manifest = &m

	// Signature.
	var sig Signature
	if sigRaw == nil || json.Unmarshal(sigRaw, &sig) != nil {
		rep.add("signature", false, "manifest.json.sig missing or unreadable")
	} else {
		pub, e1 := base64.StdEncoding.DecodeString(sig.PublicKey)
		sb, e2 := base64.StdEncoding.DecodeString(sig.Signature)
		switch {
		case e1 != nil || e2 != nil || len(pub) != ed25519.PublicKeySize:
			rep.add("signature", false, "malformed signature file")
		case !ed25519.Verify(pub, manifestRaw, sb):
			rep.add("signature", false, "Ed25519 signature does not match manifest")
		default:
			rep.SignerID = KeyFingerprint(pub)
			detail := "valid, key " + rep.SignerID
			if sig.Ephemeral {
				detail += " (ephemeral: compare with the sealing sheet)"
			}
			rep.add("signature", true, detail)
			if sig.PublicKey != m.SigningPublicKey {
				rep.add("signature", false, "signature key differs from manifest key")
			}
			if opt.TrustedSigner != "" {
				rep.add("trusted_signer", opt.TrustedSigner == sig.PublicKey, "pinned key "+opt.TrustedSigner)
			}
		}
	}

	// Files.
	listed := map[string]bool{}
	bad := 0
	for _, fe := range m.Files {
		listed[fe.Path] = true
		g, ok := seen[fe.Path]
		if !ok {
			rep.add("files", false, "missing: "+fe.Path)
			bad++
			continue
		}
		if g.sum != fe.SHA256 || g.size != fe.Size {
			rep.add("files", false, "hash mismatch: "+fe.Path)
			bad++
		}
	}
	for _, n := range order {
		if !listed[n] && n != ManifestPath && n != SignaturePath {
			rep.add("files", false, "not in manifest: "+n)
			bad++
		}
	}
	if bad == 0 {
		rep.add("files", true, fmt.Sprintf("%d files match the manifest", len(m.Files)))
	}

	// Journal.
	if journalRaw == nil {
		rep.add("journal", false, "journal.jsonl missing")
	} else {
		entries, head, err := VerifyJournal(bytes.NewReader(journalRaw))
		switch {
		case err != nil:
			rep.add("journal", false, err.Error())
		case head != m.Journal.LastHash || len(entries) != m.Journal.Entries:
			rep.add("journal", false, "journal head/length differs from manifest")
		default:
			// Every artefact written must match the manifest.
			mism := 0
			byPath := map[string]FileEntry{}
			for _, fe := range m.Files {
				byPath[fe.Path] = fe
			}
			for _, e := range entries {
				if e.Action == "write" && e.Result == ResultOK {
					if fe, ok := byPath[e.Artifact]; !ok || fe.SHA256 != e.SHA256 {
						mism++
					}
				}
			}
			rep.add("journal", mism == 0, fmt.Sprintf("%d chained entries, head %s…, %d mismatches", len(entries), head[:16], mism))
		}
	}
	return rep.finish(), nil
}

func (r *VerifyReport) finish() *VerifyReport {
	r.OK = len(r.Checks) > 0
	for _, c := range r.Checks {
		if !c.OK {
			r.OK = false
		}
	}
	return r
}

// ErrNotVerified is returned by callers when a report is not OK.
var ErrNotVerified = errors.New("archive verification failed")
