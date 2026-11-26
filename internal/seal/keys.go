package seal

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// KitFileName is the configuration file looked up next to the executable.
const KitFileName = "scelle.json"

// Kit (« trousse ») is the per-client / per-case configuration carried next to
// scelle.exe. It only holds public material plus an optional signing key.
type Kit struct {
	Label string `json:"label,omitempty"`
	// Recipients are age X25519 public keys (age1...) of the analysts.
	Recipients []string `json:"recipients"`
	// SigningKey is an optional base64 Ed25519 seed used to sign manifests.
	// Without it, a per-collection ephemeral key is used.
	SigningKey string `json:"signing_key,omitempty"`
	// SigningPublicKey is informative (for the analyst to pin).
	SigningPublicKey string `json:"signing_public_key,omitempty"`
}

// LoadKit reads a kit file.
func LoadKit(path string) (*Kit, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k Kit
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &k, nil
}

// ParsedRecipients converts the kit recipients.
func (k *Kit) ParsedRecipients() ([]age.Recipient, error) {
	var out []age.Recipient
	for _, s := range k.Recipients {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		r, err := age.ParseX25519Recipient(s)
		if err != nil {
			return nil, fmt.Errorf("recipient %q: %w", s, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// Signer returns the kit signing key, if any.
func (k *Kit) Signer() (ed25519.PrivateKey, error) {
	if k.SigningKey == "" {
		return nil, nil
	}
	seed, err := base64.StdEncoding.DecodeString(k.SigningKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing_key: expected base64 Ed25519 seed (32 bytes)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// GeneratedKit is the output of key generation.
type GeneratedKit struct {
	Kit      Kit
	Identity string // AGE-SECRET-KEY-1... — stays with the analyst, never on the USB key
}

// GenerateKit creates a new age identity and Ed25519 signing key.
func GenerateKit(label string) (*GeneratedKit, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &GeneratedKit{
		Identity: id.String(),
		Kit: Kit{
			Label:            label,
			Recipients:       []string{id.Recipient().String()},
			SigningKey:       base64.StdEncoding.EncodeToString(priv.Seed()),
			SigningPublicKey: base64.StdEncoding.EncodeToString(pub),
		},
	}, nil
}

// Encryption selects how the archive is encrypted.
type Encryption struct {
	Recipients []age.Recipient
	// RecipientStrings is recorded in the manifest.
	RecipientStrings []string
	Passphrase       string
}

func (e Encryption) Valid() error {
	if len(e.Recipients) == 0 && e.Passphrase == "" {
		return errors.New("encryption is mandatory: configure an age recipient (scelle.json) or a passphrase")
	}
	if len(e.Recipients) == 0 && len(e.Passphrase) < 12 {
		return errors.New("passphrase too short (12 characters minimum)")
	}
	return nil
}

func (e Encryption) Mode() string {
	if len(e.Recipients) > 0 {
		return "age-x25519"
	}
	return "age-scrypt"
}

func (e Encryption) ageRecipients() ([]age.Recipient, error) {
	if len(e.Recipients) > 0 {
		return e.Recipients, nil
	}
	r, err := age.NewScryptRecipient(e.Passphrase)
	if err != nil {
		return nil, err
	}
	return []age.Recipient{r}, nil
}

// Decryption holds what is needed to open an archive.
type Decryption struct {
	Identities []age.Identity
}

// IdentitiesFromFile parses an age identity file.
func IdentitiesFromFile(path string) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return age.ParseIdentities(f)
}

// PassphraseIdentity builds an scrypt identity.
func PassphraseIdentity(p string) ([]age.Identity, error) {
	id, err := age.NewScryptIdentity(p)
	if err != nil {
		return nil, err
	}
	return []age.Identity{id}, nil
}

// KeyFingerprint returns a short, human-comparable fingerprint of a public key.
func KeyFingerprint(pub []byte) string {
	s := sha256.Sum256(pub)
	h := strings.ToUpper(hex.EncodeToString(s[:8]))
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

// HashFile returns the SHA-256 of a file.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
