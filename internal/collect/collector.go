// Package collect defines the collector interface and runs collectors by
// volatility tier (RFC 3227), in parallel inside a tier, each with a deadline.
package collect

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/maxb1906/scelle/internal/seal"
)

// Volatility tiers (lower runs first).
const (
	TierSystem      = 1 // runs in parallel with the network tier (nothing precedes network)
	TierNetwork     = 1
	TierProcess     = 2
	TierDNS         = 3
	TierPersistence = 4
	TierExecution   = 5
	TierLogs        = 6
)

// TierName returns a French label for the GUI and the report.
func TierName(t int) string {
	switch t {
	case TierNetwork:
		return "Réseau et système"
	case TierProcess:
		return "Processus"
	case TierDNS:
		return "Cache DNS"
	case TierPersistence:
		return "Persistance"
	case TierExecution:
		return "Traces d'exécution"
	case TierLogs:
		return "Journaux"
	}
	return fmt.Sprintf("Palier %d", t)
}

// Collector is implemented by every artefact package.
type Collector interface {
	Name() string
	Volatility() int
	NeedsAdmin() bool
	Collect(ctx context.Context, out seal.Sink) error
}

// Profile selects the depth of collection.
type Profile string

const (
	Fast Profile = "rapide"
	Full Profile = "complet"
)

// Options is passed to collectors through the context.
type Options struct {
	Profile  Profile
	Window   time.Duration // timeline / event window; 0 = everything
	Start    time.Time     // collection start (UTC)
	Elevated bool
	Timeout  time.Duration // per collector
}

type optKey struct{}

// WithOptions attaches options to ctx.
func WithOptions(ctx context.Context, o Options) context.Context {
	return context.WithValue(ctx, optKey{}, o)
}

// OptionsFrom extracts options (zero value if absent).
func OptionsFrom(ctx context.Context) Options {
	o, _ := ctx.Value(optKey{}).(Options)
	return o
}

// Since returns the start of the collection window.
func (o Options) Since() time.Time {
	if o.Window <= 0 {
		return time.Time{}
	}
	return o.Start.Add(-o.Window)
}

var (
	regMu    sync.Mutex
	registry []Collector
)

// Register adds a collector (called from init functions).
func Register(c Collector) { regMu.Lock(); registry = append(registry, c); regMu.Unlock() }

// Registered returns all registered collectors sorted by tier then name.
func Registered() []Collector {
	regMu.Lock()
	defer regMu.Unlock()
	out := append([]Collector(nil), registry...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Volatility() != out[j].Volatility() {
			return out[i].Volatility() < out[j].Volatility()
		}
		return out[i].Name() < out[j].Name()
	})
	return out
}

// ErrSkipped can be returned (wrapped) by a collector that deliberately did nothing.
var ErrSkipped = errors.New("skipped")

// Progress is reported for each state change.
type Progress struct {
	Tier      int    `json:"tier"`
	TierName  string `json:"tierName"`
	Collector string `json:"collector"`
	State     string `json:"state"` // start, ok, error, timeout, skipped
	Message   string `json:"message,omitempty"`
	ElapsedMS int64  `json:"elapsedMs"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
}

// Run executes collectors tier by tier.
func Run(ctx context.Context, sess *seal.Session, cs []Collector, o Options, progress func(Progress)) []seal.CollectorStatus {
	if progress == nil {
		progress = func(Progress) {}
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Minute
	}
	ctx = WithOptions(ctx, o)
	tiers := map[int][]Collector{}
	var keys []int
	for _, c := range cs {
		t := c.Volatility()
		if _, ok := tiers[t]; !ok {
			keys = append(keys, t)
		}
		tiers[t] = append(tiers[t], c)
	}
	sort.Ints(keys)

	var (
		mu     sync.Mutex
		status []seal.CollectorStatus
		done   int
	)
	total := len(cs)
	for _, t := range keys {
		if ctx.Err() != nil {
			break
		}
		var wg sync.WaitGroup
		for _, c := range tiers[t] {
			wg.Add(1)
			go func(c Collector) {
				defer wg.Done()
				st := runOne(ctx, sess, c, o, func(p Progress) {
					mu.Lock()
					if p.State != "start" {
						done++
					}
					p.Done, p.Total = done, total
					mu.Unlock()
					progress(p)
				})
				mu.Lock()
				status = append(status, st)
				mu.Unlock()
			}(c)
		}
		wg.Wait()
	}
	sort.SliceStable(status, func(i, j int) bool {
		if status[i].Tier != status[j].Tier {
			return status[i].Tier < status[j].Tier
		}
		return status[i].Name < status[j].Name
	})
	return status
}

func runOne(parent context.Context, sess *seal.Session, c Collector, o Options, progress func(Progress)) seal.CollectorStatus {
	st := seal.CollectorStatus{Name: c.Name(), Tier: c.Volatility()}
	p := Progress{Tier: st.Tier, TierName: TierName(st.Tier), Collector: st.Name}
	j := sess.Journal()
	before := countFiles(sess, st.Name)

	if c.NeedsAdmin() && !o.Elevated {
		st.Result = seal.ResultSkipped
		st.Error = "administrator rights required"
		j.Append(seal.JournalEntry{Collector: st.Name, Action: "collect", Result: seal.ResultSkipped, Message: st.Error})
		p.State, p.Message = "skipped", st.Error
		progress(p)
		return st
	}

	p.State = "start"
	progress(p)
	j.Append(seal.JournalEntry{Collector: st.Name, Action: "collect_start", Result: seal.ResultInfo,
		Message: fmt.Sprintf("tier %d (%s), timeout %s", st.Tier, TierName(st.Tier), o.Timeout)})

	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	sink := sess.Scope(ctx, st.Name)
	start := time.Now()
	errc := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				errc <- fmt.Errorf("panic: %v\n%s", r, debug.Stack())
			}
		}()
		errc <- c.Collect(ctx, sink)
	}()
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
		err = ctx.Err()
	}
	st.DurationMS = time.Since(start).Milliseconds()
	st.Files = countFiles(sess, st.Name) - before
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		st.Result, st.Error = seal.ResultTimeout, fmt.Sprintf("deadline of %s exceeded; partial output kept", o.Timeout)
	case errors.Is(err, ErrSkipped):
		st.Result, st.Error = seal.ResultSkipped, err.Error()
	case err != nil:
		st.Result, st.Error = seal.ResultError, err.Error()
	default:
		st.Result = seal.ResultOK
	}
	j.Append(seal.JournalEntry{Collector: st.Name, Action: "collect_end", Result: st.Result,
		DurationMS: st.DurationMS, Message: st.Error})
	p.State, p.Message, p.ElapsedMS = st.Result, st.Error, st.DurationMS
	progress(p)
	return st
}

func countFiles(sess *seal.Session, collector string) int {
	n := 0
	for _, f := range sess.Files() {
		if f.Collector == collector {
			n++
		}
	}
	return n
}
