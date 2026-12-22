package cli_test

import (
	"strings"
	"testing"
)

func TestLabelSetListAndRemove(t *testing.T) {
	h := newHarness(t)
	h.seed()
	h.run("", "create", "web", "--image", "freebsd-15", "--network", "lan", "--storage", "default")
	tr := h.transcript()
	if out, _, code := tr.do("", "label", "web", "backup=yes", "tier=frontend"); code != 0 || !strings.Contains(out, "backup=yes") || !strings.Contains(out, "tier=frontend") {
		t.Fatalf("set: %d %q", code, out)
	}
	if out, _, code := tr.do("", "label", "web", "tier-"); code != 0 || strings.Contains(out, "tier") || !strings.Contains(out, "backup=yes") {
		t.Fatalf("remove: %d %q", code, out)
	}
	if out, _, code := tr.do("", "label", "web"); code != 0 || strings.TrimSpace(out) != "backup=yes" {
		t.Fatalf("list: %d %q", code, out)
	}
	if _, _, code := tr.do("", "label", "web", "novalue"); code == 0 {
		t.Fatal("a label without = or a trailing dash must be refused")
	}
	if out, _, code := tr.do("", "--dry-run", "label", "web", "x=y"); code != 0 || strings.Contains(out, "x=y\n") && !strings.Contains(out, "dry") {
		t.Fatalf("dry run: %d %q", code, out)
	}
	if out, _, _ := tr.do("", "label", "web"); strings.Contains(out, "x=") {
		t.Fatalf("a dry run must change nothing: %q", out)
	}
}

// Every -l reads one selector syntax: key=value terms, separated by commas or in repeated flags, all of which must
// match. A selector that could match nothing because of how it is written is refused, never answered with an empty
// list.
func TestLabelSelectorIsOneSyntax(t *testing.T) {
	h := newHarness(t)
	h.seed()
	tr := h.transcript()
	tr.ok("create", "web", "--image", "freebsd-15", "--network", "lan", "--storage", "default", "--label", "role=web", "--label", "env=prod")
	tr.ok("create", "db", "--image", "freebsd-15", "--network", "lan", "--storage", "default", "--label", "role=db", "--label", "env=prod")
	for _, args := range [][]string{
		{"list", "-l", "role=web,env=prod", "-o", "name"},
		{"list", "-l", "role=web", "-l", "env=prod", "-o", "name"},
		{"--dry-run", "stop", "-l", "role=web,env=prod"},
	} {
		if out := tr.ok(args...); !strings.Contains(out, "web") || strings.Contains(out, "db") {
			t.Errorf("%v selects %q, want web alone", args, out)
		}
	}
	for _, args := range [][]string{
		{"list", "-l", "role=web,", "-o", "name"},
		{"list", "-l", "role!=web", "-o", "name"},
		{"list", "-l", "role=web,role=db", "-o", "name"},
		{"stop", "-l", "role=web", "-l", "role=db"},
		{"logs", "-l", "role=web,prod"},
	} {
		if _, errs, code := tr.do("", args...); code != 2 || !strings.Contains(errs, "label selector") {
			t.Errorf("%v: exit %d %q, want a usage error that names the selector syntax", args, code, errs)
		}
	}
	tr.golden("label_selector")
}
