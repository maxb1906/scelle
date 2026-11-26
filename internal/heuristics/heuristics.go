// Package heuristics marks artefacts as "à vérifier" or "suspect".
// A marking is a triage hint, never a verdict. Rules are embedded as JSON
// (stdlib only, instead of YAML, to avoid a dependency).
package heuristics

import (
	_ "embed"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/maxb1906/scelle/internal/timeline"
)

//go:embed rules.json
var rulesJSON []byte

type pattern struct {
	Re  string `json:"re"`
	Why string `json:"why"`
	re  *regexp.Regexp
}

type sysBin struct {
	Dirs    []string `json:"dirs"`
	Parents []string `json:"parents"`
}

type rules struct {
	UserWritable    []string          `json:"user_writable_dirs"`
	SystemBinaries  map[string]sysBin `json:"system_binaries"`
	Lookalikes      []string          `json:"lookalikes"`
	DocumentParents []string          `json:"document_parents"`
	ShellChildren   []string          `json:"shell_children"`
	LolbinsURL      []string          `json:"lolbins_url"`
	PowerShell      []pattern         `json:"powershell_patterns"`
	CmdLine         []pattern         `json:"cmdline_patterns"`
	docParents      map[string]bool
	shellChildren   map[string]bool
	lolbins         map[string]bool
	lookalikes      map[string]bool
}

var r = mustLoad()

func set(l []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range l {
		m[strings.ToLower(s)] = true
	}
	return m
}

func mustLoad() *rules {
	var x rules
	if err := json.Unmarshal(rulesJSON, &x); err != nil {
		panic("heuristics: " + err.Error())
	}
	for i := range x.PowerShell {
		x.PowerShell[i].re = regexp.MustCompile(x.PowerShell[i].Re)
	}
	for i := range x.CmdLine {
		x.CmdLine[i].re = regexp.MustCompile(x.CmdLine[i].Re)
	}
	x.docParents, x.shellChildren = set(x.DocumentParents), set(x.ShellChildren)
	x.lolbins, x.lookalikes = set(x.LolbinsURL), set(x.Lookalikes)
	return &x
}

// Result accumulates reasons and the resulting marking.
type Result struct {
	Marking timeline.Marking
	Reasons []string
}

func (res *Result) add(m timeline.Marking, why string) {
	res.Marking = timeline.Max(res.Marking, m)
	for _, r := range res.Reasons {
		if r == why {
			return
		}
	}
	res.Reasons = append(res.Reasons, why)
}

// Merge folds another result in.
func (res *Result) Merge(o Result) {
	for _, why := range o.Reasons {
		res.add(o.Marking, why)
	}
	res.Marking = timeline.Max(res.Marking, o.Marking)
}

func norm(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	p = strings.TrimPrefix(p, `\\?\`)
	p = strings.TrimPrefix(p, `\??\`)
	return p
}

// InUserWritableDir reports whether path is in a user-writable location.
func InUserWritableDir(path string) bool {
	p := norm(path)
	if p == "" {
		return false
	}
	for _, d := range r.UserWritable {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// Signature is the outcome of a signature check.
type Signature int

const (
	SigUnknown Signature = iota
	SigValid
	SigUnsigned
	SigInvalid
)

// Path evaluates where a binary lives, combined with its signature.
func Path(path string, sig Signature) Result {
	var res Result
	if InUserWritableDir(path) {
		switch sig {
		case SigUnsigned, SigInvalid:
			res.add(timeline.Suspicious, "Binaire non signé dans un dossier modifiable par l'utilisateur")
		case SigValid:
			res.add(timeline.ToCheck, "Binaire signé dans un dossier modifiable par l'utilisateur")
		default:
			res.add(timeline.ToCheck, "Binaire dans un dossier modifiable par l'utilisateur")
		}
	}
	if sig == SigInvalid {
		res.add(timeline.Suspicious, "Signature invalide ou altérée")
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(path, `\`, "/")))
	if r.lookalikes[base] {
		res.add(timeline.Suspicious, "Nom imitant un binaire système ("+base+")")
	}
	if sb, ok := r.SystemBinaries[base]; ok && strings.ContainsAny(path, `\/`) {
		p := norm(path)
		okDir := false
		for _, d := range sb.Dirs {
			if strings.Contains(p, d) && strings.Count(strings.SplitN(p, d, 2)[1], `\`) == 0 {
				okDir = true
			}
		}
		if !okDir {
			res.add(timeline.Suspicious, "Usurpation de nom : "+base+" hors de son dossier système")
		}
	}
	return res
}

// CommandLine evaluates a command line (process, service, task, Run key, WMI consumer).
func CommandLine(cmd string) Result {
	var res Result
	if cmd == "" {
		return res
	}
	low := strings.ToLower(cmd)
	isPS := strings.Contains(low, "powershell") || strings.Contains(low, "pwsh")
	if isPS {
		for _, p := range r.PowerShell {
			if p.re.MatchString(cmd) {
				res.add(timeline.Suspicious, p.Why)
			}
		}
	}
	for _, p := range r.CmdLine {
		if p.re.MatchString(cmd) {
			res.add(timeline.Suspicious, p.Why)
		}
	}
	if strings.Contains(low, "http://") || strings.Contains(low, "https://") || strings.Contains(low, "ftp://") || strings.Contains(low, `\\`) && strings.Contains(low, "@ssl") {
		exe := strings.ToLower(filepath.Base(strings.ReplaceAll(firstToken(cmd), `\`, "/")))
		if r.lolbins[exe] || containsAny(low, r.LolbinsURL) {
			res.add(timeline.Suspicious, "LOLBin avec URL en argument")
		}
	}
	return res
}

func containsAny(s string, l []string) bool {
	for _, x := range l {
		if strings.Contains(s, strings.TrimSuffix(x, ".exe")+" ") || strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// firstToken returns the executable part of a command line.
func firstToken(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return cmd[1 : i+1]
		}
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return cmd[:i]
	}
	return cmd
}

// FirstToken is exported for collectors resolving the image of a command.
func FirstToken(cmd string) string { return firstToken(cmd) }

// Process is the input for process heuristics.
type Process struct {
	Name         string
	Path         string
	CommandLine  string
	ParentName   string
	ParentAlive  bool // parent PID exists and is older than the child
	Signature    Signature
	ImageDeleted bool
	HasNetwork   bool
}

// EvaluateProcess applies all process rules.
func EvaluateProcess(p Process) Result {
	res := Path(p.Path, p.Signature)
	res.Merge(CommandLine(p.CommandLine))
	name := strings.ToLower(p.Name)
	parent := strings.ToLower(p.ParentName)
	if p.ImageDeleted {
		res.add(timeline.Suspicious, "Image du processus supprimée du disque")
	}
	if p.ParentAlive && r.docParents[parent] && r.shellChildren[name] {
		res.add(timeline.Suspicious, "Filiation anormale : "+parent+" → "+name)
	}
	if sb, ok := r.SystemBinaries[name]; ok && p.ParentAlive && len(sb.Parents) > 0 && parent != "" {
		found := false
		for _, x := range sb.Parents {
			if x == parent {
				found = true
			}
		}
		if !found {
			res.add(timeline.Suspicious, "Parent anormal pour "+name+" : "+parent)
		}
	}
	if !p.ParentAlive && p.HasNetwork && !isBootChild(name) {
		res.add(timeline.ToCheck, "Processus parent disparu et connexion réseau active")
		if res.Marking == timeline.ToCheck && InUserWritableDir(p.Path) {
			res.add(timeline.Suspicious, "Parent disparu, réseau actif, binaire en dossier utilisateur")
		}
	}
	return res
}

// isBootChild lists processes whose parent normally exits (smss children, explorer…).
func isBootChild(name string) bool {
	switch name {
	case "csrss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "system", "smss.exe", "registry", "memory compression":
		return true
	}
	return false
}
