package collect

import (
	"context"
	"testing"
	"time"

	"github.com/maxb1906/scelle/internal/seal"
)

type fake struct {
	name  string
	tier  int
	admin bool
	fn    func(ctx context.Context, out seal.Sink) error
}

func (f fake) Name() string     { return f.name }
func (f fake) Volatility() int  { return f.tier }
func (f fake) NeedsAdmin() bool { return f.admin }
func (f fake) Collect(ctx context.Context, out seal.Sink) error {
	return f.fn(ctx, out)
}

func TestRunTiersTimeoutsPanics(t *testing.T) {
	sess, err := seal.NewSession(seal.Config{OutDir: t.TempDir(), BaseName: "T",
		Encryption: seal.Encryption{Passphrase: "correct horse battery"}})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Abort()
	var order []string
	cs := []Collector{
		fake{"late", 2, false, func(ctx context.Context, out seal.Sink) error {
			order = append(order, "late")
			return out.WriteJSON("b.json", 2)
		}},
		fake{"early", 1, false, func(ctx context.Context, out seal.Sink) error {
			order = append(order, "early")
			if OptionsFrom(ctx).Profile != Fast {
				t.Error("options not propagated")
			}
			return out.WriteJSON("a.json", 1)
		}},
		fake{"hang", 1, false, func(ctx context.Context, out seal.Sink) error {
			time.Sleep(2 * time.Second)
			return nil
		}},
		fake{"boom", 1, false, func(ctx context.Context, out seal.Sink) error { panic("x") }},
		fake{"admin", 1, true, func(ctx context.Context, out seal.Sink) error { t.Error("ran"); return nil }},
	}
	start := time.Now()
	st := Run(context.Background(), sess, cs, Options{Profile: Fast, Timeout: 200 * time.Millisecond}, nil)
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatal("hanging collector blocked the run")
	}
	got := map[string]string{}
	for _, s := range st {
		got[s.Name] = s.Result
	}
	want := map[string]string{"early": "ok", "late": "ok", "hang": "timeout", "boom": "error", "admin": "skipped"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %s want %s", k, got[k], v)
		}
	}
	if len(order) != 2 || order[0] != "early" {
		t.Errorf("tier order %v", order)
	}
}
