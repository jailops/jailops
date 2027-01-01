package cli_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"jailops.net/jailops/internal/jsonshape"
)

// The machine output of the commands is a contract: scripts parse `-o json` and `-o yaml`. The transcript records the
// main commands in both formats with the data of a small host, so a change of a member name, a type or an order shows
// as a diff of testdata/machine_output.golden. A change that is meant is accepted with `just freeze`.
//
// The shape of that output (the path and type of every member, without the values) is frozen apart, in
// testdata/freeze/machine_output.golden: the check that the frozen surface only grows (scripts/check-golden-removals.sh)
// reads the freeze directory, and a member that is removed, renamed or changes its type removes a line there.
func TestMachineOutputGoldens(t *testing.T) {
	h := newHarness(t)
	h.seed()
	h.run("", "firewall", "policy", "create", "ssh", "--default-in", "deny")
	h.run("", "firewall", "rule", "add", "ssh", "in", "--action", "allow", "--proto", "tcp", "--port", "22", "--from", "192.0.2.0/24", "--comment", "the office")
	h.run("", "jail", "create", "web", "--image", "freebsd-15", "--network", "lan", "--storage", "default", "--label", "env=prod", "--firewall-policy", "ssh")
	h.run("", "jail", "start", "web")
	tr := h.transcript()
	var shape []string
	var err error
	for _, c := range [][]string{
		{"jail", "list"},
		{"jail", "show", "web"},
		{"jail", "info", "web"},
		{"firewall", "show", "web"},
		{"firewall", "policy", "list"},
		{"firewall", "policy", "show", "ssh"},
		{"firewall", "policy", "attachments"},
		{"network", "list"},
		{"network", "show", "lan"},
		{"project", "list"},
		{"project", "show", "main"},
		{"storage", "list"},
		{"image", "list"},
		{"image", "show", "freebsd-15"},
		{"operation", "list"},
		{"doctor"},
		{"version"},
		{"version", "--client"},
	} {
		for _, f := range []string{"json", "yaml"} {
			args := append(append([]string{}, c...), "-o", f)
			out, errs, code := tr.do("", args...)
			if code != 0 {
				t.Fatalf("jailops %v: exit %d: %s", args, code, errs)
			}
			var v any
			if f == "json" {
				d := json.NewDecoder(strings.NewReader(out))
				d.UseNumber()
				err = d.Decode(&v)
			} else {
				err = yaml.Unmarshal([]byte(out), &v)
			}
			if err != nil {
				t.Fatalf("jailops %v: %v", args, err)
			}
			for _, l := range jsonshape.Lines(v) {
				shape = append(shape, "jailops "+strings.Join(args, " ")+": "+l)
			}
		}
	}
	tr.golden("machine_output")
	sort.Strings(shape)
	golden(t, "freeze/machine_output", strings.Join(shape, "\n")+"\n")
}
