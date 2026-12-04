package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/engine"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/version"
)

const usage = `Scellé %s — collecteur d'artefacts volatils Windows et Linux (lecture seule)

Usage :
  scelle                         interface graphique (Windows)
  scelle collect --out E:\ [options]
  scelle verify  <archive.scelle> [--identity cle.agekey | --passphrase]
  scelle extract <archive.scelle> --out <dossier> [--identity cle.agekey | --passphrase]
  scelle keygen  --out <dossier> [--label client]
  scelle version

collect :
  --out DIR              dossier de sortie (support externe ; le volume système est refusé)
  --case N               n° de dossier
  --operator NOM         opérateur
  --reason TEXTE         motif de la collecte
  --profile P            rapide (défaut, ~30 s) | complet
  --window W             fenêtre de la timeline : 6h, 24h, 48h (défaut), 7d, all
  --timeout D            délai max par collecteur (défaut : 45s rapide, 5m complet)
  --config FICHIER       trousse scelle.json (défaut : à côté de scelle.exe)
  --recipient age1...    destinataire age (répétable ; remplace la trousse)
  --passphrase           chiffrer par mot de passe (saisi au clavier ou variable SCELLE_PASSPHRASE)
  --ref-time RFC3339     heure de référence lue sur une horloge fiable (ex. 2026-11-26T14:03:00+01:00)
  --force-system-volume  autoriser la sortie sur le volume système (déconseillé, consigné)
  --json                 résultat au format JSON

Codes de sortie (contrat v2 des suites) : 0 succès, 2 vérification échouée (archive altérée),
3 erreur d'exécution, 4 collecte partielle, 7 mauvaise utilisation.
`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Codes de sortie de la CLI (contrat v2 des suites).
const (
	exitVerify  = 2 // vérification échouée : archive altérée ou illisible
	exitError   = 3 // erreur d'exécution
	exitPartial = 4 // collecte partielle
	exitUsage   = 7 // mauvaise utilisation
)

func runCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, usage, version.Version)
		return exitUsage
	}
	var err error
	code := 0
	switch args[0] {
	case "collect":
		code, err = cmdCollect(args[1:])
	case "verify":
		code, err = cmdVerify(args[1:], false)
	case "extract":
		code, err = cmdVerify(args[1:], true)
	case "keygen":
		err = cmdKeygen(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("scelle %s %s\n", version.Version, version.Commit)
	case "help", "--help", "-h", "/?":
		fmt.Printf(usage, version.Version)
	default:
		fmt.Fprintf(os.Stderr, "commande inconnue %q\n\n", args[0])
		fmt.Fprintf(os.Stderr, usage, version.Version)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		if code == 0 {
			code = exitError
		}
	}
	return code
}

// ParseWindow accepts 6h, 24h, 48h, 7d/7j, all/tout.
func ParseWindow(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "48h":
		return 48 * time.Hour, nil
	case "all", "tout", "0":
		return 0, nil
	}
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "j") {
		var n int
		if _, err := fmt.Sscanf(s[:len(s)-1], "%d", &n); err != nil || n <= 0 {
			return 0, fmt.Errorf("fenêtre invalide %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("fenêtre invalide %q", s)
	}
	return d, nil
}

// kitPath returns the default kit next to the executable.
func kitPath() string {
	exe, err := os.Executable()
	if err != nil {
		return seal.KitFileName
	}
	return filepath.Join(filepath.Dir(exe), seal.KitFileName)
}

// resolveEncryption picks age recipients (flags, then kit) or a passphrase.
func resolveEncryption(config string, recipients []string, usePass bool, pass string) (seal.Encryption, *seal.Kit, error) {
	var kit *seal.Kit
	if config == "" {
		config = kitPath()
		if _, err := os.Stat(config); err != nil {
			config = ""
		}
	}
	if config != "" {
		k, err := seal.LoadKit(config)
		if err != nil {
			return seal.Encryption{}, nil, err
		}
		kit = k
	}
	if usePass {
		return seal.Encryption{Passphrase: pass}, kit, nil
	}
	var list []string
	if len(recipients) > 0 {
		list = recipients
	} else if kit != nil {
		list = kit.Recipients
	}
	k := seal.Kit{Recipients: list}
	r, err := k.ParsedRecipients()
	if err != nil {
		return seal.Encryption{}, kit, err
	}
	if len(r) == 0 {
		return seal.Encryption{}, kit, errors.New("aucun destinataire age configuré (scelle.json à côté de l'exe, --recipient) : utiliser --passphrase en repli")
	}
	var rs []string
	for _, x := range list {
		if x = strings.TrimSpace(x); x != "" && !strings.HasPrefix(x, "#") {
			rs = append(rs, x)
		}
	}
	return seal.Encryption{Recipients: r, RecipientStrings: rs}, kit, nil
}

func readPassphrase(prompt string, confirm bool) (string, error) {
	if p := os.Getenv("SCELLE_PASSPHRASE"); p != "" {
		return p, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("mot de passe : aucun terminal interactif (définir SCELLE_PASSPHRASE)")
	}
	fmt.Fprint(os.Stderr, prompt)
	a, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Confirmer : ")
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(a) != string(b) {
			return "", errors.New("les mots de passe ne correspondent pas")
		}
	}
	return string(a), nil
}

func cmdCollect(args []string) (int, error) {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	out := fs.String("out", "", "")
	caseN := fs.String("case", "", "")
	op := fs.String("operator", "", "")
	reason := fs.String("reason", "", "")
	profile := fs.String("profile", "rapide", "")
	window := fs.String("window", "48h", "")
	timeout := fs.Duration("timeout", 0, "")
	config := fs.String("config", "", "")
	var recips multiFlag
	fs.Var(&recips, "recipient", "")
	usePass := fs.Bool("passphrase", false, "")
	ref := fs.String("ref-time", "", "")
	force := fs.Bool("force-system-volume", false, "")
	asJSON := fs.Bool("json", false, "")
	fs.Usage = func() { fmt.Fprintf(os.Stderr, usage, version.Version) }
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if *out == "" {
		return exitUsage, errors.New("--out est obligatoire")
	}
	var prof collect.Profile
	switch strings.ToLower(*profile) {
	case "rapide", "fast":
		prof = collect.Fast
	case "complet", "full":
		prof = collect.Full
	default:
		return exitUsage, fmt.Errorf("profil inconnu %q", *profile)
	}
	win, err := ParseWindow(*window)
	if err != nil {
		return exitUsage, err
	}
	req := engine.Request{OutDir: *out, Profile: prof, Window: win, Timeout: *timeout,
		Case:              seal.CaseInfo{Number: *caseN, Operator: *op, Reason: *reason},
		ForceSystemVolume: *force, Mode: "cli"}
	if *ref != "" {
		t, err := time.Parse(time.RFC3339, *ref)
		if err != nil {
			return exitUsage, fmt.Errorf("--ref-time : %w", err)
		}
		req.RefTime, req.RefTakenAt = t, time.Now()
	}
	if err := engine.CheckOutDir(*out, *force); err != nil {
		return exitError, err
	}
	pass := ""
	if *usePass {
		if pass, err = readPassphrase("Mot de passe de chiffrement (12 caractères min.) : ", true); err != nil {
			return exitError, err
		}
	}
	enc, kit, err := resolveEncryption(*config, recips, *usePass, pass)
	if err != nil {
		return exitError, err
	}
	req.Encryption = enc
	if kit != nil {
		if req.Signer, err = kit.Signer(); err != nil {
			return exitError, err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	logw := io.Writer(os.Stderr)
	fmt.Fprintf(logw, "Scellé %s — collecte %s, fenêtre %s, sortie %s\n", version.Version, prof, engine.WindowLabel(win), *out)
	res, err := engine.Run(ctx, req, func(p collect.Progress) {
		switch p.State {
		case "start":
			fmt.Fprintf(logw, "  [%d/%d] %-12s %s…\n", p.Done, p.Total, p.TierName, p.Collector)
		case "ok":
			fmt.Fprintf(logw, "  [%d/%d] %-12s %s ok (%d ms)\n", p.Done, p.Total, p.TierName, p.Collector, p.ElapsedMS)
		default:
			fmt.Fprintf(logw, "  [%d/%d] %-12s %s %s : %s\n", p.Done, p.Total, p.TierName, p.Collector, p.State, p.Message)
		}
	})
	if err != nil {
		return exitError, err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
	} else {
		fmt.Printf("\nArchive   : %s\nSHA-256   : %s\nFiche     : %s\nSignature : clé %s%s\nDurée     : %s\n",
			res.Result.ArchivePath, res.Result.ArchiveSHA256, res.FichePath, res.Result.SigningKeyID,
			map[bool]string{true: " (éphémère)", false: ""}[res.Result.EphemeralKey],
			(time.Duration(res.DurationMS) * time.Millisecond).Round(100*time.Millisecond))
		fmt.Printf("Timeline  : %d événements, %d suspects, %d à vérifier\n", res.TimelineCount, res.Summary.Suspicious, res.Summary.ToCheck)
		if res.Partial {
			fmt.Println("\nCOLLECTE PARTIELLE :")
			for _, r := range res.Reasons {
				fmt.Println("  -", r)
			}
		}
	}
	if res.Partial {
		return exitPartial, nil
	}
	return 0, nil
}

func cmdVerify(args []string, extract bool) (int, error) {
	name := "verify"
	if extract {
		name = "extract"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	identity := fs.String("identity", "", "")
	usePass := fs.Bool("passphrase", false, "")
	signer := fs.String("signer", "", "")
	out := fs.String("out", "", "")
	asJSON := fs.Bool("json", false, "")
	// Allow the archive before or after the flags.
	var archive string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		archive, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	if archive == "" && fs.NArg() > 0 {
		archive = fs.Arg(0)
	}
	if archive == "" {
		return exitUsage, errors.New("archive manquante")
	}
	if extract && *out == "" {
		return exitUsage, errors.New("--out est obligatoire pour extract")
	}
	opt := seal.VerifyOptions{TrustedSigner: *signer}
	var err error
	switch {
	case *identity != "":
		opt.Identities, err = seal.IdentitiesFromFile(*identity)
	case *usePass || os.Getenv("SCELLE_PASSPHRASE") != "":
		var p string
		if p, err = readPassphrase("Mot de passe : ", false); err == nil {
			opt.Identities, err = seal.PassphraseIdentity(p)
		}
	default:
		err = errors.New("--identity <fichier .agekey> ou --passphrase requis")
	}
	if err != nil {
		return exitError, err
	}
	if extract {
		if entries, _ := os.ReadDir(*out); len(entries) > 0 {
			return exitUsage, fmt.Errorf("%s n'est pas vide", *out)
		}
		if err := os.MkdirAll(*out, 0o700); err != nil {
			return exitError, err
		}
		opt.ExtractTo, _ = filepath.Abs(*out)
	}
	rep, err := seal.Verify(archive, opt)
	if err != nil {
		return exitError, err
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(rep)
	} else {
		fmt.Printf("Archive : %s\nSHA-256 : %s\n", rep.Archive, rep.ArchiveSHA256)
		if m := rep.Manifest; m != nil {
			fmt.Printf("Dossier : %s — machine %s — collecte %s → %s\n", m.Case.Number, m.Host.Hostname, m.Collection.Started, m.Collection.Finished)
		}
		for _, c := range rep.Checks {
			mark := "OK  "
			if !c.OK {
				mark = "ÉCHEC"
			}
			fmt.Printf("  [%s] %-14s %s\n", mark, c.Name, c.Detail)
		}
		if rep.OK {
			fmt.Println("Résultat : archive intègre.")
		} else {
			fmt.Println("Résultat : ARCHIVE ALTÉRÉE OU ILLISIBLE.")
		}
		if extract && rep.OK {
			fmt.Println("Extrait dans", opt.ExtractTo, "— ouvrir timeline.html et fiche-scelle.html.")
		}
	}
	if !rep.OK {
		return exitVerify, seal.ErrNotVerified
	}
	return 0, nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "")
	label := fs.String("label", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out est obligatoire")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	kitFile := filepath.Join(*out, seal.KitFileName)
	idFile := filepath.Join(*out, "analyste.agekey")
	for _, f := range []string{kitFile, idFile} {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("%s existe déjà", f)
		}
	}
	g, err := seal.GenerateKit(*label)
	if err != nil {
		return err
	}
	kb, _ := json.MarshalIndent(g.Kit, "", "  ")
	if err := os.WriteFile(kitFile, append(kb, '\n'), 0o600); err != nil {
		return err
	}
	idText := fmt.Sprintf("# Scellé — clé privée de l'analyste (%s), créée %s\n# Ne JAMAIS copier sur la clé USB de collecte.\n# public key: %s\n%s\n",
		*label, time.Now().UTC().Format(time.RFC3339), g.Kit.Recipients[0], g.Identity)
	if err := os.WriteFile(idFile, []byte(idText), 0o600); err != nil {
		return err
	}
	fmt.Printf("Trousse créée :\n  %s   → à copier à côté de scelle.exe (clé publique + clé de signature)\n  %s → À GARDER chez l'analyste (déchiffrement)\nDestinataire age : %s\nClé de signature : %s\n",
		kitFile, idFile, g.Kit.Recipients[0], g.Kit.SigningPublicKey)
	return nil
}
