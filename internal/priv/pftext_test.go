package priv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

// The shapes in which pfctl opens a path a ruleset names, as pfctl's lexer reads them (each one was run against pfctl on
// FreeBSD 15.2: it read the file): no ruleset that reaches pfctl holds one, with or without the admin assertion.
var pfFileReaders = []string{
	"table <t> persist file \"/root/sec\"\n",
	"table <t> persist file '/root/sec'\n",
	"table <t> persist fi\\\nle \"/root/sec\"\n",
	"table <t> persist f\\ile \"/root/sec\"\n",
	"table <t> persist FILE \"/root/sec\"\n",
	"table <t> persist fi\x01le \"/root/sec\"\n",
	"f = \"file\"\ntable <t> persist $f \"/root/sec\"\n",
	"include \"/root/sec\"\n",
	"  in\\\nclude '/root/sec'\n",
	"pass in on jo0a all\ninclude \"/root/sec\"\n",
	"load anchor \"x\" from \"/root/sec\"\n",
	"set fingerprints \"/root/sec\"\n",
	"anchor \"x\" {\n table <t> persist file \"/root/sec\"\n}\n",
	"pass in on jo0a label \"x\" file \"/root/sec\"\n",
}

func TestPFRulesetNeverReadsAFile(t *testing.T) {
	e := newEnv(t)
	cfg := e.cfg
	cfg.Admin.RawPF = true
	raw, _ := NewLocal(cfg, Deps{PF: e.pf}, WithoutChown())
	for _, rs := range pfFileReaders {
		for name, ctx := range map[string]context.Context{"plain": context.Background(), "admin": WithAdmin(context.Background(), "root")} {
			for lname, l := range map[string]*Local{"default": e.local, "admin-raw-pf": raw} {
				if _, err := l.PF().Validate(ctx, "jailops/x", rs); err == nil {
					t.Errorf("%s/%s: Validate accepted %q", name, lname, rs)
				} else if strings.Contains(err.Error(), "/root/sec") {
					t.Errorf("the refusal carries the ruleset's text: %v", err)
				}
				if err := l.PF().Load(ctx, "jailops/x", rs); err == nil {
					t.Errorf("%s/%s: Load accepted %q", name, lname, rs)
				}
			}
		}
	}
}

func TestPFWordsAsPfctlReadsThem(t *testing.T) {
	for _, rs := range []string{
		"pass in on jo0a label \"file\" keep state\n",
		"pass in on jo0a label 'include load file'\n",
		"# table <t> persist file \"/root/sec\"\npass in on jo0a\n",
		"# a comment that goes on \\\ntable <t> persist file \"/root/sec\"\npass in on jo0a\n", // pfctl reads the second line as comment
		"pass in on jo0a label \"x\\\" file \\\"y\"\n",                                         // \" inside a string is a quote
		"pass in on jo0a label \"x\\\\\" file \"/root/sec\"\n",                                 // pfctl: the second backslash escapes the quote, file is inside
		"table <s_file> persist { 10.0.0.1 }\n",
		"pass in on jo0a proto tcp to port { 80, 443 } label \"jo-1\" keep state (if-bound)\n",
		"pass in on jo0a set prio 3\n",
	} {
		if err := checkPFWords(rs, false); err != nil {
			t.Errorf("%q: %v", rs, err)
		}
	}
	if err := checkPFWords("set skip on lo0\n", false); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("set without admin-raw-pf: %v", err)
	}
	if err := checkPFWords("pass in on jo0a\nse\\\nt skip on lo0\n", false); !api.IsCode(err, api.CodeForbidden) {
		t.Errorf("set split by a continuation: %v", err)
	}
	// a carriage return, a form feed or DEL is refused outright: pfctl reads \r as a token of its own and stops a word at
	// DEL, so either could hide where a statement starts or split a word
	for _, rs := range []string{"\rset skip on lo0\n", "pass in on jo0a\r\nset skip on lo0\n", "\fset skip on lo0\n", "table <t> persist fi\x7fle \"/x\"\n", "table <t> persist fi\fle \"/x\"\n"} {
		if err := checkPFWords(rs, false); err == nil {
			t.Errorf("%q was accepted", rs)
		}
	}
	if err := checkPFWords("set skip on lo0\n", true); err != nil {
		t.Errorf("set with admin-raw-pf: %v", err)
	}
	err := checkPFWords("pass in on jo0a\n\ntable <t> persist file \"/root/sec\"\n", true)
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("the refusal names the line: %v", err)
	}
}

// Every ruleset the renderer writes passes: none of them makes pfctl read a file, uses a macro or sets an option.
func TestRenderedRulesetsPassThePFWords(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "render", "testdata", "pf_*.golden"))
	if len(files) == 0 {
		t.Fatal("no rendered rulesets")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkPFWords(string(b), false); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
}
