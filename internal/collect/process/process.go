// Package process collects running processes, their tree, loaded modules,
// image hashes and signatures. LSASS is never opened.
package process

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/fileinfo"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
)

type collector struct{}

func init() { collect.Register(collector{}) }

func (collector) Name() string     { return "processus" }
func (collector) Volatility() int  { return collect.TierProcess }
func (collector) NeedsAdmin() bool { return false }

func (collector) Collect(ctx context.Context, out seal.Sink) error { return collectProcesses(ctx, out) }

// Proc is one process.
type Proc struct {
	PID          uint32            `json:"pid"`
	PPID         uint32            `json:"ppid"`
	Name         string            `json:"name"`
	Path         string            `json:"path,omitempty"`
	CommandLine  string            `json:"command_line,omitempty"`
	User         string            `json:"user,omitempty"`
	UserSID      string            `json:"user_sid,omitempty"`
	Integrity    string            `json:"integrity,omitempty"`
	Session      uint32            `json:"session"`
	Threads      uint32            `json:"threads"`
	Created      time.Time         `json:"created,omitempty"`
	ParentAlive  bool              `json:"parent_alive"`
	ParentName   string            `json:"parent_name,omitempty"`
	ImageDeleted bool              `json:"image_deleted,omitempty"`
	SHA256       string            `json:"sha256,omitempty"`
	Signature    *fileinfo.SigInfo `json:"signature,omitempty"`
	Network      []string          `json:"network,omitempty"`
	Modules      int               `json:"modules,omitempty"`
	Marking      timeline.Marking  `json:"marking"`
	Reasons      []string          `json:"reasons,omitempty"`
	Note         string            `json:"note,omitempty"`
}

// Module is a DLL loaded in a process.
type Module struct {
	Path   string `json:"path"`
	Base   string `json:"base"`
	Size   uint32 `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Signed string `json:"signature,omitempty"`
}

// LinkParents sets ParentAlive / ParentName, handling PID reuse: a parent
// created after its child is a recycled PID, i.e. the real parent is gone.
func LinkParents(ps []Proc) {
	byPID := map[uint32]*Proc{}
	for i := range ps {
		byPID[ps[i].PID] = &ps[i]
	}
	for i := range ps {
		p := &ps[i]
		par, ok := byPID[p.PPID]
		if !ok || p.PPID == p.PID || p.PID == 0 {
			continue
		}
		if !p.Created.IsZero() && !par.Created.IsZero() && par.Created.After(p.Created) {
			continue // recycled PID
		}
		p.ParentAlive, p.ParentName = true, par.Name
	}
}

// Tree renders an indented process tree.
func Tree(ps []Proc) string {
	children := map[uint32][]*Proc{}
	var roots []*Proc
	for i := range ps {
		p := &ps[i]
		if p.ParentAlive {
			children[p.PPID] = append(children[p.PPID], p)
		} else {
			roots = append(roots, p)
		}
	}
	byTime := func(l []*Proc) {
		sort.SliceStable(l, func(i, j int) bool {
			if l[i].Created.Equal(l[j].Created) {
				return l[i].PID < l[j].PID
			}
			return l[i].Created.Before(l[j].Created)
		})
	}
	byTime(roots)
	var b strings.Builder
	seen := map[uint32]bool{}
	var walk func(p *Proc, depth int)
	walk = func(p *Proc, depth int) {
		if seen[p.PID] || depth > 64 {
			return
		}
		seen[p.PID] = true
		mark := ""
		if p.Marking == timeline.Suspicious {
			mark = "  [SUSPECT: " + strings.Join(p.Reasons, "; ") + "]"
		} else if p.Marking == timeline.ToCheck {
			mark = "  [à vérifier: " + strings.Join(p.Reasons, "; ") + "]"
		}
		orphan := ""
		if depth == 0 && p.PPID != 0 {
			orphan = fmt.Sprintf(" (parent %d disparu)", p.PPID)
		}
		created := ""
		if !p.Created.IsZero() {
			created = p.Created.UTC().Format("2006-01-02 15:04:05Z") + " "
		}
		fmt.Fprintf(&b, "%s%d %s %s%s%s\n", strings.Repeat("  ", depth), p.PID, p.Name, created, orphan, mark)
		if p.CommandLine != "" {
			fmt.Fprintf(&b, "%s    > %s\n", strings.Repeat("  ", depth), p.CommandLine)
		}
		kids := children[p.PID]
		byTime(kids)
		for _, k := range kids {
			walk(k, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return b.String()
}
