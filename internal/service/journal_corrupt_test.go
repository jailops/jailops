package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"jailops.net/jailops/internal/plan"
)

// A record that does not parse is moved aside and the read fails: a plan of that run id is refused, not started as if
// no run were open, and a second damaged record of the same id does not overwrite the first one kept aside.
func TestJournalCorruptRecordRefusesTheRun(t *testing.T) {
	dir := t.TempDir()
	j, err := newFileJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := filepath.Join(dir, "start~alpha_web.json")
	ran := false
	pl := plan.New("start-jail alpha_web", plan.Step{Name: "x", Do: func(context.Context) error { ran = true; return nil }})
	for i := 0; i < 2; i++ {
		if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := j.Get(ctx, "start/alpha_web"); err == nil || ok {
			t.Fatalf("a damaged record reads as %v, %v", ok, err)
		}
		if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := (&plan.Executor{Journal: j}).Run(ctx, "start/alpha_web", pl); err == nil || ran {
			t.Fatalf("a run of a damaged record's id was started: %v", err)
		}
	}
	if got := j.corruptFiles(); len(got) != 4 {
		t.Fatalf("each damaged record is kept aside: %v", got)
	}
}
