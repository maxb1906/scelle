// Package report renders the printable sealing sheet (« fiche de scellé »).
package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

// Summary counts markings and lists the most relevant findings.
type Summary struct {
	Total      int              `json:"total"`
	InWindow   int              `json:"inWindow"`
	Suspicious int              `json:"suspicious"`
	ToCheck    int              `json:"toCheck"`
	Top        []timeline.Event `json:"top"`
}

// Summarise builds a Summary from windowed events.
func Summarise(all, windowed []timeline.Event, top int) Summary {
	s := Summary{Total: len(all), InWindow: len(windowed)}
	var sus, chk []timeline.Event
	for _, e := range all {
		switch e.Marking {
		case timeline.Suspicious:
			s.Suspicious++
			sus = append(sus, e)
		case timeline.ToCheck:
			s.ToCheck++
			chk = append(chk, e)
		}
	}
	timeline.Sort(sus)
	timeline.Sort(chk)
	for i := len(sus) - 1; i >= 0 && len(s.Top) < top; i-- {
		s.Top = append(s.Top, sus[i])
	}
	for i := len(chk) - 1; i >= 0 && len(s.Top) < top; i-- {
		s.Top = append(s.Top, chk[i])
	}
	return s
}

// Data feeds the template.
type Data struct {
	Manifest seal.Manifest
	// Result is nil for the copy stored inside the archive (the final hash is not known yet).
	Result  *seal.Result
	Summary *Summary
	// ArchiveName is the expected archive file name.
	ArchiveName string
}

var funcs = template.FuncMap{
	"dur": func(ms int64) string { return (time.Duration(ms) * time.Millisecond).Round(10 * time.Millisecond).String() },
	"uptime": func(s float64) string {
		d := time.Duration(s) * time.Second
		return fmt.Sprintf("%d j %02d h %02d min", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60)
	},
	"tier":    func(t int) string { return fmt.Sprint(t) },
	"size":    humanSize,
	"group":   func(s string) string { return groupHex(s) },
	"offset":  func(f *float64) string { return fmt.Sprintf("%+.1f s", *f) },
	"ts":      func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") },
	"mark":    func(m timeline.Marking) string { return map[timeline.Marking]string{"suspect": "suspect", "a_verifier": "à vérifier"}[m] },
	"results": resultLabel,
}

func resultLabel(r string) string {
	switch r {
	case seal.ResultOK:
		return "terminé"
	case seal.ResultError:
		return "erreur"
	case seal.ResultTimeout:
		return "délai dépassé"
	case seal.ResultSkipped:
		return "non exécuté"
	}
	return r
}

func humanSize(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d o", n)
	}
	div, exp := int64(u), 0
	for m := n / u; m >= u; m /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %co", float64(n)/float64(div), "KMGTPE"[exp])
}

// groupHex splits a hex digest in groups of 8 for reading aloud / comparing.
func groupHex(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 8 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := i + 8
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}

var tmpl = template.Must(template.New("fiche").Funcs(funcs).Parse(ficheHTML))

// WriteFiche renders the sealing sheet.
func WriteFiche(w io.Writer, d Data) error { return tmpl.Execute(w, d) }

const ficheHTML = `<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Fiche de scellé — {{.Manifest.Case.Number}}</title>
<style>
body{font:12.5px/1.45 "Segoe UI",system-ui,sans-serif;color:#111;max-width:820px;margin:24px auto;padding:0 16px}
h1{font-size:22px;margin:0}h2{font-size:14px;margin:22px 0 6px;padding-bottom:3px;border-bottom:2px solid #1f4e79;color:#1f4e79;text-transform:uppercase;letter-spacing:.04em}
.top{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px double #111;padding-bottom:8px}
.case{font-size:16px;font-weight:700}
table{width:100%;border-collapse:collapse}td,th{border:1px solid #999;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#eef2f6;width:32%;font-weight:600}
table.list th{width:auto}
.hash{font:600 15px/1.5 Consolas,"Courier New",monospace;letter-spacing:.03em;padding:10px;border:2px solid #111;background:#f7f7f7;word-break:break-all}
.mono{font-family:Consolas,"Courier New",monospace;word-break:break-all}
.warn{border-left:4px solid #b3261e;background:#fdecea;padding:6px 10px;margin:8px 0}
.note{color:#444;font-size:11.5px}
.sig td{height:46px}
.sus{color:#b3261e;font-weight:600}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}table{break-inside:avoid}}
</style></head><body>
<div class="top"><div><h1>Fiche de scellé</h1><div class="note">Scellé {{.Manifest.Tool.Version}} — collecte d'artefacts volatils Windows</div></div>
<div class="case">Dossier n° {{.Manifest.Case.Number}}</div></div>

{{if .Manifest.Collection.Partial}}<div class="warn"><b>Collecte partielle.</b>{{range .Manifest.Collection.PartialReasons}}<br>• {{.}}{{end}}</div>{{end}}

<h2>Dossier</h2>
<table>
<tr><th>N° de dossier</th><td>{{.Manifest.Case.Number}}</td></tr>
<tr><th>Opérateur</th><td>{{.Manifest.Case.Operator}}</td></tr>
<tr><th>Motif</th><td>{{.Manifest.Case.Reason}}</td></tr>
</table>

<h2>Machine analysée</h2>
<table>
<tr><th>Nom</th><td>{{.Manifest.Host.Hostname}}{{if .Manifest.Host.Domain}} ({{.Manifest.Host.Domain}}){{end}}</td></tr>
{{if .Manifest.Host.MachineSID}}<tr><th>SID machine</th><td class="mono">{{.Manifest.Host.MachineSID}}</td></tr>{{end}}
<tr><th>Système</th><td>{{.Manifest.Host.OS}} {{.Manifest.Host.Build}} {{.Manifest.Host.Arch}}</td></tr>
<tr><th>Fuseau horaire</th><td>{{.Manifest.Host.TimeZone}}</td></tr>
<tr><th>Heure système (UTC)</th><td>{{.Manifest.Host.UTCTime}}</td></tr>
<tr><th>Heure système (locale)</th><td>{{.Manifest.Host.LocalTime}}</td></tr>
{{if .Manifest.Case.ReferenceTime}}<tr><th>Heure de référence opérateur</th><td>{{.Manifest.Case.ReferenceTime}}{{if .Manifest.Host.ClockOffsetSeconds}} — décalage de l'horloge : <b>{{offset .Manifest.Host.ClockOffsetSeconds}}</b>{{end}}</td></tr>{{end}}
{{if .Manifest.Host.UptimeSeconds}}<tr><th>Durée de fonctionnement</th><td>{{uptime .Manifest.Host.UptimeSeconds}} (démarrage {{.Manifest.Host.BootTime}})</td></tr>{{end}}
<tr><th>Compte d'exécution</th><td>{{.Manifest.Host.RunAs}} — {{if .Manifest.Host.Elevated}}administrateur (élevé){{else}}<b>non élevé</b>{{end}}</td></tr>
</table>

<h2>Collecte</h2>
<table>
<tr><th>Début / fin (UTC)</th><td>{{.Manifest.Collection.Started}} → {{.Manifest.Collection.Finished}}</td></tr>
<tr><th>Profil / fenêtre</th><td>{{.Manifest.Collection.Profile}} / {{.Manifest.Collection.Window}}</td></tr>
<tr><th>Outil</th><td>{{.Manifest.Tool.Name}} {{.Manifest.Tool.Version}}{{if .Manifest.Tool.Commit}} ({{.Manifest.Tool.Commit}}){{end}}<br><span class="mono">SHA-256 {{.Manifest.Tool.SHA256}}</span></td></tr>
</table>
<table class="list" style="margin-top:6px">
<tr><th>Palier</th><th>Collecteur</th><th>Résultat</th><th>Durée</th><th>Fichiers</th></tr>
{{range .Manifest.Collectors}}<tr><td>{{tier .Tier}}</td><td>{{.Name}}</td><td>{{results .Result}}{{if .Error}}<div class="note">{{.Error}}</div>{{end}}</td><td>{{dur .DurationMS}}</td><td>{{.Files}}</td></tr>
{{end}}</table>

{{with .Summary}}<h2>Aperçu (aide au tri, pas un verdict)</h2>
<p>{{.Total}} événements dans la timeline, dont {{.InWindow}} dans la fenêtre ; <span class="sus">{{.Suspicious}} marqués « suspect »</span>, {{.ToCheck}} « à vérifier ».</p>
{{if .Top}}<table class="list"><tr><th>Horodatage UTC</th><th>Source</th><th>Description</th><th>Marquage</th></tr>
{{range .Top}}<tr><td class="mono">{{ts .Time}}</td><td>{{.Source}}</td><td>{{.Description}}</td><td>{{mark .Marking}}</td></tr>{{end}}</table>{{end}}
{{end}}

<h2>Scellé</h2>
<table>
<tr><th>Archive</th><td class="mono">{{.ArchiveName}}{{with .Result}} ({{size .ArchiveSize}}){{end}}</td></tr>
<tr><th>Chiffrement</th><td>{{.Manifest.Collection.Encryption}}{{range .Manifest.Collection.Recipients}}<br><span class="mono">{{.}}</span>{{end}}</td></tr>
<tr><th>Fichiers scellés</th><td>{{len .Manifest.Files}} (+ manifeste et signature)</td></tr>
<tr><th>Tête du journal chaîné</th><td class="mono">{{.Manifest.Journal.LastHash}} ({{.Manifest.Journal.Entries}} entrées)</td></tr>
{{with .Result}}<tr><th>Empreinte du manifeste</th><td class="mono">SHA-256 {{.ManifestSHA256}}</td></tr>
<tr><th>Clé de signature</th><td><b>{{.SigningKeyID}}</b>{{if .EphemeralKey}} (clé éphémère : cette fiche fait foi){{end}}<br><span class="mono">{{.SigningPublicKey}}</span></td></tr>{{end}}
</table>
{{with .Result}}<p style="margin:10px 0 4px"><b>Empreinte SHA-256 de l'archive</b></p>
<div class="hash">{{group .ArchiveSHA256}}</div>
{{else}}<p class="note">Cette copie est scellée dans l'archive : l'empreinte finale de l'archive figure sur la fiche imprimée à côté de l'archive et dans le fichier .sha256.</p>{{end}}

<h2>Empreinte de Scellé sur la machine</h2>
<ul>{{range .Manifest.Footprint}}<li>{{.}}</li>{{end}}</ul>

<h2>Chaîne de traçabilité</h2>
<table class="list sig">
<tr><th style="width:16%">Date / heure</th><th>Remis par (nom, signature)</th><th>Reçu par (nom, signature)</th><th style="width:22%">Motif / lieu</th></tr>
<tr><td></td><td></td><td></td><td></td></tr><tr><td></td><td></td><td></td><td></td></tr>
<tr><td></td><td></td><td></td><td></td></tr><tr><td></td><td></td><td></td><td></td></tr>
</table>
<p style="margin-top:18px">Signature de l'opérateur ayant réalisé la collecte : ________________________________</p>
<p class="note">Vérification : <span class="mono">scelle verify {{.ArchiveName}} --identity &lt;clé&gt;</span> recalcule toutes les empreintes, la chaîne du journal et la signature.</p>
</body></html>
`
