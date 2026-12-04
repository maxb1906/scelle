// Package engine orchestrates a complete collection: session, collectors,
// timeline, sealing sheet and final sealing. It is shared by the CLI and the GUI.
package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/fileinfo"
	"github.com/maxb1906/scelle/internal/ntfs"
	"github.com/maxb1906/scelle/internal/report"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/version"
	"github.com/maxb1906/scelle/internal/winutil"
)

// Request describes a collection.
type Request struct {
	OutDir            string
	Case              seal.CaseInfo
	Profile           collect.Profile
	Window            time.Duration // 0 = everything
	Timeout           time.Duration // per collector, 0 = profile default
	Encryption        seal.Encryption
	Signer            ed25519.PrivateKey // nil = ephemeral key
	ForceSystemVolume bool
	// RefTime is the operator reference time, RefTakenAt the system time when it was typed.
	RefTime    time.Time
	RefTakenAt time.Time
	// Mode is "cli", "gui" or "suite" (recorded in the footprint).
	Mode string
	// ExtraFootprint is appended to the footprint: what the caller left on
	// the machine (the Géomètre console in remote mode: network logon,
	// pushed files, working folder, timestamps).
	ExtraFootprint  []string
	WebviewDataPath string
	// Collectors overrides the registered list (tests).
	Collectors []collect.Collector
}

// Outcome is the result of a collection.
type Outcome struct {
	Result        *seal.Result           `json:"result"`
	Manifest      seal.Manifest          `json:"-"`
	Statuses      []seal.CollectorStatus `json:"statuses"`
	Summary       report.Summary         `json:"summary"`
	FichePath     string                 `json:"fichePath"`
	FicheHTML     string                 `json:"-"`
	Partial       bool                   `json:"partial"`
	Reasons       []string               `json:"reasons"`
	DurationMS    int64                  `json:"durationMs"`
	TimelineCount int                    `json:"timelineCount"`
}

// ErrSystemVolume is returned when the output folder is on the analysed system volume.
var ErrSystemVolume = errors.New("le dossier de sortie est sur le volume système de la machine analysée : choisir un support externe (ou forcer explicitement)")

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// BaseName builds SCELLE_<HOST>_<YYYYMMDD-HHMMSSZ>.
func BaseName(host string, t time.Time) string {
	h := strings.Trim(unsafeChars.ReplaceAllString(strings.ToUpper(host), "-"), "-")
	if h == "" {
		h = "HOTE"
	}
	return fmt.Sprintf("SCELLE_%s_%s", h, t.UTC().Format("20060102-150405Z"))
}

// WindowLabel renders a window for humans.
func WindowLabel(d time.Duration) string {
	if d <= 0 {
		return "tout"
	}
	if d%(24*time.Hour) == 0 && d >= 72*time.Hour {
		return fmt.Sprintf("%dj", int(d.Hours()/24))
	}
	return fmt.Sprintf("%dh", int(d.Hours()))
}

// DefaultTimeout per profile.
func DefaultTimeout(p collect.Profile) time.Duration {
	if p == collect.Full {
		return 5 * time.Minute
	}
	return 45 * time.Second
}

// CheckOutDir refuses the system volume unless forced.
func CheckOutDir(dir string, force bool) error {
	if dir == "" {
		return errors.New("dossier de sortie manquant")
	}
	sys, err := winutil.OnSystemVolume(dir)
	if err != nil {
		return err
	}
	if sys && !force {
		return ErrSystemVolume
	}
	return nil
}

// Run performs the whole collection.
func Run(ctx context.Context, req Request, progress func(collect.Progress)) (*Outcome, error) {
	start := time.Now().UTC()
	if req.Profile == "" {
		req.Profile = collect.Fast
	}
	if req.Timeout <= 0 {
		req.Timeout = DefaultTimeout(req.Profile)
	}
	if err := CheckOutDir(req.OutDir, req.ForceSystemVolume); err != nil {
		return nil, err
	}
	elevated := winutil.IsElevated()
	privs, privErr := winutil.EnablePrivileges(winutil.WantedPrivileges...)

	hostname, _ := os.Hostname()
	base := BaseName(hostname, start)
	cfg := seal.Config{OutDir: req.OutDir, BaseName: base, Encryption: req.Encryption, Signer: req.Signer}
	sess, err := seal.NewSession(cfg)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			sess.Abort()
		}
	}()

	exe, _ := os.Executable()
	exeSum, _, _ := seal.HashFile(exe)
	tool := seal.ToolInfo{Name: "scelle", Version: version.Version, Commit: version.Commit, SHA256: exeSum, Path: exe}
	j := sess.Journal()
	j.Append(seal.JournalEntry{Collector: "scelle", Action: "start", Result: seal.ResultInfo,
		Message: fmt.Sprintf("scelle %s (%s) sha256=%s case=%q operator=%q reason=%q profile=%s mode=%s elevated=%v",
			tool.Version, exe, exeSum, req.Case.Number, req.Case.Operator, req.Case.Reason, req.Profile, req.Mode, elevated)})
	if len(privs) > 0 || privErr != nil {
		msg := "enabled: " + strings.Join(privs, ", ")
		if privErr != nil {
			msg += " (" + privErr.Error() + ")"
		}
		j.Append(seal.JournalEntry{Collector: "scelle", Action: "enable_privileges", Result: seal.ResultInfo, Message: msg})
	}

	cs := req.Collectors
	if cs == nil {
		cs = collect.Registered()
	}
	opts := collect.Options{Profile: req.Profile, Window: req.Window, Start: start, Elevated: elevated, Timeout: req.Timeout}
	fileinfo.Reset()
	statuses := collect.Run(ctx, sess, cs, opts, progress)
	ntfs.CloseVolumes()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("collecte annulée : aucune archive produite (%w)", ctx.Err())
	}

	// Host information (system collector) with a portable fallback.
	host, found := collect.HostFrom(sess.Shared())
	if !found {
		host = seal.HostInfo{Hostname: hostname, Arch: runtime.GOARCH, OS: runtime.GOOS}
	}
	host.LocalTime = start.Local().Format(time.RFC3339Nano)
	host.UTCTime = start.Format(time.RFC3339Nano)
	host.Elevated = elevated
	host.Privileges = privs
	if !req.RefTime.IsZero() {
		taken := req.RefTakenAt
		if taken.IsZero() {
			taken = start
		}
		off := taken.Sub(req.RefTime).Seconds()
		host.ClockOffsetSeconds = &off
		req.Case.ReferenceTime = req.RefTime.UTC().Format(time.RFC3339)
	}

	reasons := sess.Shared().Strings(collect.KeyPartial)
	if !elevated && runtime.GOOS == "windows" { // Linux: reason added by the system collector
		reasons = append([]string{"exécution sans droits administrateur : Security.evtx, Prefetch, Amcache, lecture NTFS brute et DLL des processus protégés non collectés"}, reasons...)
	}
	for _, st := range statuses {
		switch st.Result {
		case seal.ResultError, seal.ResultTimeout:
			reasons = append(reasons, fmt.Sprintf("collecteur %s : %s", st.Name, st.Error))
		case seal.ResultSkipped:
			if st.Error != "" {
				reasons = append(reasons, fmt.Sprintf("collecteur %s non exécuté : %s", st.Name, st.Error))
			}
		}
	}
	reasons = dedupe(reasons)

	// Timeline.
	sys := sess.Scope(ctx, "timeline")
	all := sess.Events()
	if bt, err := time.Parse(time.RFC3339Nano, host.BootTime); err == nil {
		all = append(all, timeline.Event{Time: bt, Source: "systeme", Type: "demarrage",
			Description: "Démarrage du système (heure système − uptime)", Reliability: timeline.ReliabilityCollection})
	}
	all = append(all, timeline.Event{Time: start, Source: "systeme", Type: "collecte",
		Description: "Début de la collecte Scellé", Reliability: timeline.ReliabilityCollection})
	timeline.Sort(all)
	windowed := timeline.Window(all, start, req.Window)
	var notes []string
	if v, ok := sess.Shared().Get(collect.KeyAuditProcessCreation); ok {
		if on, _ := v.(bool); !on {
			notes = append(notes, "L'audit de création de processus (4688) est désactivé sur cette machine : l'absence d'événement 4688 ne signifie pas qu'aucun programme n'a été lancé.")
		}
	}
	hdr := timeline.Header{Title: "Timeline — " + host.Hostname, Case: req.Case.Number, Operator: req.Case.Operator,
		Host: host.Hostname, CollectedAt: start, Window: WindowLabel(req.Window), WindowHours: req.Window.Hours(),
		Partial: len(reasons) > 0, Notes: notes}
	var hb bytes.Buffer
	if err := timeline.WriteHTML(&hb, hdr, all); err == nil {
		sys.CopyFrom("timeline.html", &hb)
	}
	var cb bytes.Buffer
	if err := timeline.WriteCSV(&cb, windowed); err == nil {
		sys.CopyFrom("timeline.csv", &cb)
	}
	cb.Reset()
	if err := timeline.WriteCSV(&cb, timeline.Window(all, start, 0)); err == nil {
		sys.CopyFrom("timeline-complete.csv", &cb)
	}
	sum := report.Summarise(all, windowed, 15)

	finished := time.Now().UTC()
	m := seal.Manifest{
		Tool: tool, Case: req.Case, Host: host, Collectors: statuses,
		Collection: seal.CollectionInfo{
			Started: start.Format(time.RFC3339Nano), Finished: finished.Format(time.RFC3339Nano),
			Profile: string(req.Profile), Window: WindowLabel(req.Window),
			Partial: len(reasons) > 0, PartialReasons: reasons,
			Encryption: req.Encryption.Mode(), Recipients: req.Encryption.RecipientStrings,
		},
		Footprint: footprint(req, exe, privs),
	}
	// Inner sealing sheet (without the final archive hash).
	var fb bytes.Buffer
	m.Files = sess.Files()
	m.Journal.Entries, m.Journal.LastHash = j.Len(), j.LastHash()
	if err := report.WriteFiche(&fb, report.Data{Manifest: m, Summary: &sum, ArchiveName: base + ".scelle"}); err == nil {
		sess.Scope(ctx, "report").CopyFrom("fiche-scelle.html", &fb)
	}
	m.Files = nil

	res, err := sess.Finish(m)
	if err != nil {
		return nil, err
	}
	ok = true
	// Outer sealing sheet: metadata only (no artefact content), with the final hash.
	m.Files = nil
	for _, f := range sess.Files() {
		if f.Path != seal.ManifestPath && f.Path != seal.SignaturePath {
			m.Files = append(m.Files, f)
		}
	}
	var ob bytes.Buffer
	report.WriteFiche(&ob, report.Data{Manifest: m, Result: res, ArchiveName: filepath.Base(res.ArchivePath)})
	fiche := filepath.Join(req.OutDir, base+"_fiche.html")
	if err := os.WriteFile(fiche, ob.Bytes(), 0o600); err != nil {
		fiche = ""
	}
	return &Outcome{Result: res, Manifest: m, Statuses: statuses, Summary: sum, FichePath: fiche,
		FicheHTML: ob.String(), Partial: len(reasons) > 0, Reasons: reasons,
		DurationMS: time.Since(start).Milliseconds(), TimelineCount: len(all)}, nil
}

func footprint(req Request, exe string, privs []string) []string {
	fp := []string{
		fmt.Sprintf("Exécution de %s (PID %d) en mode %s ; Windows crée normalement un fichier Prefetch SCELLE.EXE-*.pf si le Prefetch est actif.", exe, os.Getpid(), req.Mode),
		"Si l'audit de création de processus est actif, un événement 4688 pour scelle.exe est généré par Windows ; l'accès à des objets audités peut générer des événements 4656/4663.",
		"Aucune écriture dans le registre, aucun service, pilote ni tâche créés, aucun journal modifié ; WinVerifyTrust en mode cache uniquement (aucune requête réseau).",
		"Fichiers écrits uniquement dans le dossier de sortie : archive .scelle, empreinte .sha256, fiche HTML ; fichiers temporaires (débordement chiffré, exports .evtx) supprimés à la fin.",
		"Le processus LSASS n'est jamais ouvert.",
		"Les fichiers hachés ou copiés sont ouverts en lecture seule ; si la mise à jour de la date de dernier accès NTFS est active (fsutil behavior query disablelastaccess), Windows peut l'actualiser. Les fichiers verrouillés (Amcache, ruches) sont lus via le volume brut, sans passer par le système de fichiers.",
	}
	if len(privs) > 0 {
		fp = append(fp, "Privilèges activés sur le jeton du processus Scellé uniquement (non persistant) : "+strings.Join(privs, ", ")+".")
	}
	if req.WebviewDataPath != "" {
		fp = append(fp, "Données WebView2 de l'interface graphique stockées dans "+req.WebviewDataPath+" (hors volume système).")
	}
	if req.ForceSystemVolume {
		fp = append(fp, "ATTENTION : sortie forcée sur le volume système par l'opérateur ("+req.OutDir+").")
	}
	return append(fp, req.ExtraFootprint...)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
