package cli_test

import (
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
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

// The other places that read a selector use the same syntax: logs, logs forward (both selectors) and backup policy create.
func TestLabelSelectorOtherCallSites(t *testing.T) {
	h := newHarness(t)
	h.seed()
	tr := h.transcript()
	h.srv.SeedJail(api.Jail{Metadata: api.ObjectMeta{Name: "web1", Project: "main", Labels: map[string]string{"env": "prod", "role": "web"}},
		Spec: api.JailSpec{Image: "freebsd-15"}})
	h.srv.SeedJailLog("main", "web1", "messages", []byte("Mar  1 08:52:00 web1 nginx[9]: listening\n"))
	if out := tr.ok("logs", "-l", "env=prod,role=web"); !strings.Contains(out, "listening") {
		t.Errorf("logs -l env=prod,role=web: %q", out)
	}
	tr.ok("backup", "key", "create", "--recipient", "age1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	tr.ok("backup", "target", "create", "vault", "--kind", "node", "--url", "https://b.example:8443", "--fingerprint", "abcd")
	tr.ok("backup", "policy", "create", "nightly", "--selector", "env=prod,role=web", "--target", "vault", "--schedule", "0 2 * * *")
	tr.ok("backup", "policy", "create", "everything", "--target", "vault", "--schedule", "0 3 * * *")
	tr.ok("logs", "forward", "create", "fwd", "--url", "tls://logs.example.com:6514", "--selector", "env=prod,role=web", "--exclude-selector", "tier=front,tier2=x")
	out := tr.ok("logs", "forward", "list", "-o", "json")
	for _, want := range []string{`"env": "prod"`, `"role": "web"`, `"tier": "front"`, `"tier2": "x"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the sink does not hold %s: %s", want, out)
		}
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"logs", "forward", "create", "bad", "--url", "tls://logs.example.com:6514", "--exclude-selector", "env=dev,env=staging"}, "--exclude-selector: the label selector names the key"},
		{[]string{"logs", "forward", "create", "bad", "--url", "tls://logs.example.com:6514", "--selector", "env"}, "--selector: \"env\" is not key=value"},
		{[]string{"backup", "policy", "create", "bad", "--selector", "env=prod,", "--target", "vault", "--schedule", "0 2 * * *"}, "--selector: \"\" is not key=value"},
		{[]string{"list", "-l", "_role=web"}, "invalid label key"},
	} {
		if _, errs, code := tr.do("", c.args...); code != 2 || !strings.Contains(errs, c.want) {
			t.Errorf("%v: exit %d %q, want a usage error with %q", c.args, code, errs, c.want)
		}
	}
	if _, errs, _ := tr.do("", "list", "-l", "_role=web"); strings.Contains(errs, "is not key=value") {
		t.Errorf("an invalid key is not a missing =: %q", errs)
	}
}

// Completing after a comma completes the next term and keeps the ones before it.
func TestLabelSelectorCompletesAfterAComma(t *testing.T) {
	h := newHarness(t)
	h.seed()
	h.srv.SeedJail(api.Jail{Metadata: api.ObjectMeta{Name: "web1", Project: "main", Labels: map[string]string{"env": "prod", "role": "web"}},
		Spec: api.JailSpec{Image: "freebsd-15"}})
	for _, c := range []struct{ typed, want string }{
		{"env=prod,ro", "env=prod,role="},
		{"env=prod,role=w", "env=prod,role=web"},
	} {
		names, _ := h.complete("list", "-l", c.typed)
		if len(names) != 1 || names[0] != c.want {
			t.Errorf("completing %q gives %v, want %q", c.typed, names, c.want)
		}
	}
}
