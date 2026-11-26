// Package persist holds the logic shared by the persistence collectors:
// the normalised entry, command-line → image resolution, per-profile
// environment expansion and evaluation (hash, signature, heuristics).
package persist

import (
	"regexp"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect/fileinfo"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/timeline"
)

// Entry is one persistence mechanism instance.
type Entry struct {
	Mechanism string            `json:"mechanism"`
	Location  string            `json:"location"`
	Name      string            `json:"name"`
	Command   string            `json:"command,omitempty"`
	Image     string            `json:"image,omitempty"`
	Payload   string            `json:"payload,omitempty"` // DLL/script loaded by rundll32, regsvr32, wscript…
	User      string            `json:"user,omitempty"`
	LastWrite time.Time         `json:"last_write,omitempty"`
	TimeKind  string            `json:"time_kind,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	Signature *fileinfo.SigInfo `json:"signature,omitempty"`
	Exists    *bool             `json:"image_exists,omitempty"`
	Marking   timeline.Marking  `json:"marking"`
	Reasons   []string          `json:"reasons,omitempty"`
	Extra     map[string]any    `json:"extra,omitempty"`
}

var envRe = regexp.MustCompile(`%([A-Za-z0-9_()]+)%`)

// Expand replaces %VAR% using vars (case-insensitive); unknown variables stay.
func Expand(s string, vars map[string]string) string {
	return envRe.ReplaceAllStringFunc(s, func(m string) string {
		k := strings.ToUpper(m[1 : len(m)-1])
		if v, ok := vars[k]; ok && v != "" {
			return v
		}
		return m
	})
}

// UserVars builds the environment of a given profile.
func UserVars(base map[string]string, profile string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[strings.ToUpper(k)] = v
	}
	if profile != "" {
		out["USERPROFILE"] = profile
		out["APPDATA"] = profile + `\AppData\Roaming`
		out["LOCALAPPDATA"] = profile + `\AppData\Local`
		out["TEMP"] = profile + `\AppData\Local\Temp`
		out["TMP"] = out["TEMP"]
		if len(profile) >= 2 && profile[1] == ':' {
			out["HOMEDRIVE"] = profile[:2]
			out["HOMEPATH"] = profile[2:]
		}
	}
	return out
}

var exts = []string{".exe", ".com", ".bat", ".cmd", ".dll", ".sys", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".scr", ".cpl", ".msi", ".lnk", ".ocx", ".jar"}

// splitUnquoted finds the end of an unquoted path such as C:\Program Files\x\y.exe -a.
func splitUnquoted(s string) (string, string) {
	if tok := heuristics.FirstToken(s); !strings.ContainsAny(tok, `\/:`) {
		return tok, strings.TrimSpace(s[len(tok):])
	}
	low := strings.ToLower(s)
	best := -1
	for _, e := range exts {
		for from := 0; ; {
			i := strings.Index(low[from:], e)
			if i < 0 {
				break
			}
			end := from + i + len(e)
			if end == len(low) || low[end] == ' ' || low[end] == ',' || low[end] == '"' || low[end] == '\t' {
				if best < 0 || end < best {
					best = end
				}
				break
			}
			from = end
		}
	}
	if best < 0 {
		tok := heuristics.FirstToken(s)
		return tok, strings.TrimSpace(s[len(tok):])
	}
	return s[:best], strings.TrimSpace(s[best:])
}

// Split separates the executable from its arguments.
func Split(cmd string) (exe, args string) {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return cmd[1 : i+1], strings.TrimSpace(cmd[i+2:])
		}
	}
	return splitUnquoted(cmd)
}

// NormalisePath turns registry/driver notations into a Win32 path.
func NormalisePath(p string, vars map[string]string) string {
	p = strings.TrimSpace(strings.Trim(p, `"`))
	p = Expand(p, vars)
	low := strings.ToLower(p)
	sysroot := vars["SYSTEMROOT"]
	if sysroot == "" {
		sysroot = `C:\Windows`
	}
	switch {
	case strings.HasPrefix(low, `\??\`):
		p = p[4:]
	case strings.HasPrefix(low, `\\?\`):
		p = p[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		p = sysroot + p[11:]
	case strings.HasPrefix(low, `system32\`), strings.HasPrefix(low, `syswow64\`):
		p = sysroot + `\` + p
	}
	return p
}

// Resolve finds the image (and loaded payload) of a command line.
// exists checks a candidate path; it may be nil (no lookup in System32).
func Resolve(cmd string, vars map[string]string, exists func(string) bool) (image, payload string) {
	exe, args := Split(Expand(cmd, vars))
	image = NormalisePath(exe, vars)
	if image != "" && !strings.ContainsAny(image, `\/`) {
		sysroot := vars["SYSTEMROOT"]
		if sysroot == "" {
			sysroot = `C:\Windows`
		}
		name := image
		if !strings.Contains(name, ".") {
			name += ".exe"
		}
		for _, dir := range []string{sysroot + `\System32\`, sysroot + `\`, sysroot + `\System32\WindowsPowerShell\v1.0\`} {
			if exists != nil && exists(dir+name) {
				image = dir + name
				break
			}
		}
	}
	base := strings.ToLower(image[strings.LastIndexAny(image, `\/`)+1:])
	if !strings.Contains(base, ".") {
		base += ".exe"
	}
	switch base {
	case "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe":
		for _, a := range strings.Fields(args) {
			if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "-") {
				// regsvr32 /i:x scrobj.dll, msiexec /i x.msi
				if i := strings.Index(a, ":"); i > 0 && len(a) > i+1 && strings.ContainsAny(a[i+1:], `\/`) {
					payload = a[i+1:]
					break
				}
				continue
			}
			p, _ := Split(a)
			payload = NormalisePath(strings.SplitN(p, ",", 2)[0], vars)
			break
		}
	}
	return image, payload
}

// Evaluate hashes/verifies the image and payload and applies heuristics.
// verify=false only hashes (fast profile).
func Evaluate(e *Entry, verify bool) {
	var res heuristics.Result
	check := func(path string) (heuristics.Signature, string, *fileinfo.SigInfo, bool) {
		if path == "" || !strings.Contains(path, `:\`) {
			return heuristics.SigUnknown, "", nil, true
		}
		var inf fileinfo.Info
		if verify {
			inf = fileinfo.HashAndVerify(path)
		} else {
			inf = fileinfo.Hash(path)
		}
		return inf.Signature.Heuristic(), inf.SHA256, inf.Signature, inf.Exists
	}
	sig, sum, si, ok := check(e.Image)
	e.SHA256, e.Signature = sum, si
	if e.Image != "" && strings.Contains(e.Image, `:\`) {
		ex := ok
		e.Exists = &ex
		if !ok {
			res.Merge(heuristics.Result{Marking: timeline.ToCheck, Reasons: []string{"Binaire référencé introuvable sur le disque"}})
		}
	}
	res.Merge(heuristics.Path(e.Image, sig))
	if e.Payload != "" {
		psig, psum, _, pok := check(e.Payload)
		r := heuristics.Path(e.Payload, psig)
		res.Merge(r)
		if e.Extra == nil {
			e.Extra = map[string]any{}
		}
		e.Extra["payload_sha256"] = psum
		if !pok {
			res.Merge(heuristics.Result{Marking: timeline.ToCheck, Reasons: []string{"Charge utile introuvable : " + e.Payload}})
		}
	}
	res.Merge(heuristics.CommandLine(e.Command))
	e.Marking = timeline.Max(timeline.Max(e.Marking, res.Marking), timeline.Info)
	for _, r := range res.Reasons {
		e.Reasons = appendUnique(e.Reasons, r)
	}
}

func appendUnique(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

// Flag raises the marking of an entry with a reason.
func (e *Entry) Flag(m timeline.Marking, why string) {
	e.Marking = timeline.Max(e.Marking, m)
	e.Reasons = appendUnique(e.Reasons, why)
}

// Event converts an entry into a timeline event.
func (e *Entry) Event(source, artifact string) timeline.Event {
	desc := e.Mechanism + " — " + e.Name
	if e.Command != "" {
		desc += " : " + e.Command
	}
	desc += " (" + e.Location + ")"
	rel := e.TimeKind
	if rel == "" {
		rel = timeline.ReliabilityKeyLastWrite
	}
	return timeline.Event{Time: e.LastWrite, Source: source, Type: "persistance_" + e.Mechanism, Description: desc,
		User: e.User, Path: e.Image, SHA256: e.SHA256, Marking: e.Marking, Reasons: e.Reasons,
		Reliability: rel, Artifact: artifact}
}

// BaseVars returns the machine-level environment of the collector process.
func BaseVars(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		if i := strings.Index(kv, "="); i > 0 {
			out[strings.ToUpper(kv[:i])] = kv[i+1:]
		}
	}
	if out["SYSTEMROOT"] == "" {
		out["SYSTEMROOT"] = `C:\Windows`
	}
	if out["WINDIR"] == "" {
		out["WINDIR"] = out["SYSTEMROOT"]
	}
	return out
}
