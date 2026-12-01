package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/engine"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/version"
)

// suiteTool implements "scelle suite": the Géomètre console contract
// (github.com/maxb1906/socle/suite). No window, no prompt: the archive is
// always encrypted to age recipients given by the console (parameter
// "recipients") or by the kit next to the exe; never by passphrase.
type suiteTool struct{}

func (suiteTool) Manifest() suite.Manifest {
	return suite.Manifest{
		Tool: "scelle", Version: version.Version, Domain: "forensic", Scope: suite.ScopeMachine,
		Profiles: []suite.Profile{{
			ID:        "rapide",
			Label:     suite.T3("Collecte volatile et timeline 48 h", "Vluchtige verzameling en tijdlijn van 48 u", "Volatile collection and 48 h timeline"),
			Admin:     suite.AdminRequired,
			Remote:    true,
			DurationS: 120,
			// recipients : destinataires age ; case, operator, reason : référence
			// d'intervention ; console_footprint : empreinte laissée par la console ;
			// allow_system_volume : sortie sur le volume système (mode distant).
			Params: map[string]any{"recipients": []any{}, "window": "48h", "case": "", "operator": "", "reason": "",
				"console_footprint": []any{}, "allow_system_volume": true},
			Footprint: suite.T3(
				"Exécution de scelle.exe (Prefetch, événement 4688 si audité) ; lecture seule des artefacts ; archive chiffrée écrite dans le dossier de travail. À distance : session WinRM et fichiers poussés par la console, consignés dans la fiche de scellé. Préférer une collecte locale depuis une clé quand c'est possible.",
				"Uitvoering van scelle.exe (Prefetch, gebeurtenis 4688 indien geaudit); artefacten alleen gelezen; versleuteld archief geschreven in de werkmap. Op afstand: WinRM-sessie en bestanden die door de console worden gepusht, vastgelegd in de verzegelingsfiche. Geef waar mogelijk de voorkeur aan een lokale verzameling vanaf een USB-stick.",
				"Runs scelle.exe (Prefetch, event 4688 when audited); read-only access to artefacts; encrypted archive written to the working folder. Remotely: WinRM session and files pushed by the console, recorded in the sealing sheet. Prefer a local collection from a USB key when possible."),
		}},
		Outputs: []string{"scelle", "sha256", "html"},
	}
}

func (suiteTool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	win, err := ParseWindow(req.Param("window", "48h"))
	if err != nil {
		return nil, err
	}
	enc, kit, err := resolveEncryption("", req.ParamList("recipients"), false, "")
	if err != nil {
		return nil, fmt.Errorf("encryption: %w (set scelle recipients in the Géomètre configuration)", err)
	}
	r := engine.Request{OutDir: req.Out, Profile: collect.Fast, Window: win, Encryption: enc, Mode: "suite",
		Case:              seal.CaseInfo{Number: req.Param("case", ""), Operator: req.Param("operator", ""), Reason: req.Param("reason", "")},
		ForceSystemVolume: req.ParamBool("allow_system_volume", true),
		ExtraFootprint:    req.ParamList("console_footprint")}
	if kit != nil {
		if r.Signer, err = kit.Signer(); err != nil {
			return nil, err
		}
	}
	if err := engine.CheckOutDir(req.Out, r.ForceSystemVolume); err != nil {
		return nil, err
	}
	em.Phase("collect", suite.T3("Collecte dans l'ordre de volatilité", "Verzameling in volgorde van vluchtigheid", "Collection in order of volatility"))
	out, err := engine.Run(ctx, r, func(p collect.Progress) {
		if p.State == "start" {
			em.Info(fmt.Sprintf("[%d/%d] %s %s", p.Done, p.Total, p.TierName, p.Collector))
		} else if p.Total > 0 {
			em.Progress(95 * p.Done / p.Total)
		}
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return &suite.Result{Summary: suite.T3("Collecte interrompue avant le scellement.", "Verzameling onderbroken vóór de verzegeling.", "Collection interrupted before sealing.")}, nil
		}
		return nil, err
	}
	res := &suite.Result{}
	ref := ""
	if out.FichePath != "" {
		ref = filepath.Base(out.FichePath)
	}
	// Artefacts : archive scellée, empreinte et fiche (rien d'autre n'est déclaré).
	for _, p := range []string{out.Result.ArchivePath, out.Result.SidecarPath, out.FichePath} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			res.Artifacts = append(res.Artifacts, suite.Artifact{Path: filepath.Base(p), Kind: suite.KindFor(p)})
		}
	}
	for i, e := range out.Summary.Top {
		sev := suite.SevMedium
		if e.Marking == timeline.Suspicious {
			sev = suite.SevHigh
		}
		title := fmt.Sprintf("%s — %s", e.Time.UTC().Format("2006-01-02 15:04Z"), e.Description)
		f := suite.Finding{ID: fmt.Sprintf("SCE-%s-%02d", strings.ToUpper(string(e.Marking)), i+1), Severity: sev, TitleKey: "timeline." + e.Type,
			Params: map[string]string{"source": e.Source, "type": e.Type, "path": e.Path}, Title: suite.T3(title, title, title),
			Hint: suite.T3(strings.Join(e.Reasons, " ; "), strings.Join(e.Reasons, "; "), strings.Join(e.Reasons, "; ")), Ref: ref}
		res.Findings = append(res.Findings, f)
		em.Finding(f)
	}
	s := out.Summary
	res.Counts.High, res.Counts.Medium = s.Suspicious, s.ToCheck
	res.Summary = suite.T3(
		fmt.Sprintf("Collecte scellée (%d fichiers, archive chiffrée SHA-256 %s…). Timeline : %d événements, %d suspect(s), %d à vérifier.", out.Result.Files, short(out.Result.ArchiveSHA256), out.TimelineCount, s.Suspicious, s.ToCheck),
		fmt.Sprintf("Verzegelde verzameling (%d bestanden, versleuteld archief SHA-256 %s…). Tijdlijn: %d gebeurtenissen, %d verdacht, %d te controleren.", out.Result.Files, short(out.Result.ArchiveSHA256), out.TimelineCount, s.Suspicious, s.ToCheck),
		fmt.Sprintf("Sealed collection (%d files, encrypted archive SHA-256 %s…). Timeline: %d events, %d suspicious, %d to check.", out.Result.Files, short(out.Result.ArchiveSHA256), out.TimelineCount, s.Suspicious, s.ToCheck))
	for _, reason := range out.Reasons {
		res.Gaps = append(res.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: suite.T3(reason, reason, reason)})
	}
	if out.Result.EphemeralKey {
		res.Gaps = append(res.Gaps, suite.Gap{Reason: "ephemeral_signing_key", Impact: suite.T3(
			"Signature par clé éphémère : la fiche de scellé ne prouve pas l'identité de l'opérateur (aucune clé de signature dans la trousse).",
			"Ondertekend met een tijdelijke sleutel: de verzegelingsfiche bewijst de identiteit van de operator niet (geen ondertekeningssleutel in de kit).",
			"Signed with an ephemeral key: the sealing sheet does not prove the operator's identity (no signing key in the kit).")})
	}
	return res, nil
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
