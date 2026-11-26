package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"

	"filippo.io/age"
)

// spillThreshold is the size above which a buffered artefact is moved out of
// memory into a temporary file. The temporary file lives in the output folder
// and is itself age-encrypted with an ephemeral in-memory key, so no plaintext
// artefact ever touches the disk.
const spillThreshold = 16 << 20

// spillBuffer accumulates one artefact, hashing it on the fly.
type spillBuffer struct {
	dir      string
	id       *age.X25519Identity
	mem      bytes.Buffer
	file     *os.File
	enc      io.WriteCloser
	size     int64
	h        hash.Hash
	maxBytes int64
}

func newSpillBuffer(dir string, id *age.X25519Identity) *spillBuffer {
	return &spillBuffer{dir: dir, id: id, h: sha256.New(), maxBytes: spillThreshold}
}

func (b *spillBuffer) Write(p []byte) (int, error) {
	b.h.Write(p)
	b.size += int64(len(p))
	if b.enc != nil {
		return b.enc.Write(p)
	}
	if int64(b.mem.Len()+len(p)) <= b.maxBytes {
		return b.mem.Write(p)
	}
	f, err := os.CreateTemp(b.dir, "spill-*.age")
	if err != nil {
		return 0, err
	}
	enc, err := age.Encrypt(f, b.id.Recipient())
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return 0, err
	}
	b.file, b.enc = f, enc
	if _, err := enc.Write(b.mem.Bytes()); err != nil {
		return 0, err
	}
	b.mem = bytes.Buffer{}
	return enc.Write(p)
}

func (b *spillBuffer) sum() string { return hex.EncodeToString(b.h.Sum(nil)) }

// reader returns the buffered content. Must be called once, after all writes.
func (b *spillBuffer) reader() (io.Reader, error) {
	if b.enc == nil {
		return bytes.NewReader(b.mem.Bytes()), nil
	}
	if err := b.enc.Close(); err != nil {
		return nil, err
	}
	if _, err := b.file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return age.Decrypt(b.file, b.id)
}

func (b *spillBuffer) cleanup() {
	if b.file != nil {
		name := b.file.Name()
		b.file.Close()
		os.Remove(name)
		b.file = nil
	}
	b.mem = bytes.Buffer{}
}
