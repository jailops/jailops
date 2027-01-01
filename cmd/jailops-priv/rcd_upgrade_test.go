package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRCSubr is the part of rc.subr the scripts use: run_rc_command with the prefixes of rc.subr (fast, force, one,
// quiet), which set rc_fast, rc_force and rc_quiet as rc.subr does.
const fakeRCSubr = `
load_rc_config() { :; }
warn() { echo "$*" >&2; }
run_rc_command() {
	rc_arg=$1
	case $rc_arg in
	fast*) rc_arg=${rc_arg#fast}; rc_fast=yes; rc_quiet=yes ;;
	force*) rc_arg=${rc_arg#force}; rc_force=yes ;;
	one*) rc_arg=${rc_arg#one} ;;
	quiet*) rc_arg=${rc_arg#quiet}; rc_quiet=yes ;;
	esac
	eval "\$${rc_arg}_cmd"
}
`

// runRCScript runs a packaged rc script the way pre is set up (pre is shell code run before the script is sourced:
// rc_shutdown=reboot is /etc/rc.shutdown, autoboot=yes is /etc/rc at boot), with arg as its argument, and returns what
// the stubbed commands logged.
func runRCScript(t *testing.T, script, pre, arg string, edit func(string) string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rc.subr"), []byte(fakeRCSubr), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "rc.d", script))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "/etc/rc.subr", filepath.Join(dir, "rc.subr"))
	text = strings.Replace(text, `run_rc_command "$1"`, `run_rc_command "$rcarg"`, 1)
	if edit != nil {
		text = edit(text)
	}
	stub := filepath.Join(dir, "stub")
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"$*\" >> "+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", pre+"\nrcarg="+arg+"\n. "+filepath.Join(dir, "script"))
	cmd.Env = append(os.Environ(), "STUB="+stub)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", script, arg, err, out)
	}
	got, _ := os.ReadFile(log)
	return string(got)
}

// pkg(8) with HANDLE_RC_SCRIPTS=yes restarts the rc scripts of a package it upgrades (service NAME stop, then start)
// and stops them when it removes the package (faststop). The shutdown script stops the jails only at a shutdown of
// the host or when told to with forcestop, so an upgrade never stops a jail.
func TestRCDShutdownStopsJailsOnlyAtShutdown(t *testing.T) {
	cli := func(s string) string {
		return strings.Replace(s, `: ${jailops_shutdown_cli:="/usr/local/bin/jailops"}`, `jailops_shutdown_cli=$STUB`, 1)
	}
	enabled := "jailopsd_enable=YES"
	for _, c := range []struct{ pre, arg, want string }{
		{enabled, "stop", ""},                                      // pkg upgrade, or service jailops_shutdown stop
		{enabled, "faststop", ""},                                  // pkg delete
		{enabled, "restart", ""},                                   // service jailops_shutdown restart
		{enabled + "; rc_shutdown=reboot", "faststop", "stop-all"}, // /etc/rc.shutdown
		{enabled, "forcestop", "stop-all"},                         // by hand
	} {
		var got string
		if c.arg == "restart" {
			got = runRCScript(t, "jailops_shutdown", c.pre, "stop", cli) + runRCScript(t, "jailops_shutdown", c.pre, "start", cli)
		} else {
			got = runRCScript(t, "jailops_shutdown", c.pre, c.arg, cli)
		}
		if !strings.Contains(got, c.want) || c.want == "" && got != "" {
			t.Errorf("%q %s: the CLI was called with %q, want %q", c.pre, c.arg, got, c.want)
		}
	}
}

// The boot script of commit confirmed puts back an unconfirmed host change at boot only: the restart of a package
// upgrade must leave a change that waits for its confirmation to the helper and its deadline.
func TestRCDRevertActsOnlyAtBoot(t *testing.T) {
	helper := func(s string) string { return strings.ReplaceAll(s, "/usr/local/libexec/jailops-priv", "$STUB") }
	for _, c := range []struct {
		pre, arg string
		want     bool
	}{
		{"", "start", false},                // pkg upgrade
		{"", "quietstart", false},           // pkg install of a new version
		{"autoboot=yes", "faststart", true}, // /etc/rc at boot
		{"autoboot=no", "quietstart", true}, // /etc/rc, multi-user from single-user
		{"", "forcestart", true},            // by hand
	} {
		got := runRCScript(t, "jailops_revert", c.pre, c.arg, helper)
		if strings.Contains(got, "revert-pending") != c.want {
			t.Errorf("%q %s: the helper was called with %q", c.pre, c.arg, got)
		}
	}
}

// The package's pre-deinstall script cleans up after the helper when the package is removed, and leaves everything
// when an upgrade removes the old version: pkg passes the package name as the only argument in both cases and sets
// PKG_UPGRADE=true for an upgrade.
func TestPreDeinstallCleansUpOnRemovalOnly(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "pkg", "pre-deinstall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, upgrade := range []bool{true, false} {
		dir := t.TempDir()
		conf := filepath.Join(dir, "jailops.conf")
		rec := filepath.Join(dir, "dns-resolver-addrs.json")
		log := filepath.Join(dir, "log")
		_ = os.WriteFile(conf, []byte("# Managed by JailOps\nserver:\n"), 0o644)
		_ = os.WriteFile(rec, []byte(`["2001:db8:77:1::1","2001:db8:77:2::1"]`), 0o644)
		bin := filepath.Join(dir, "bin")
		_ = os.Mkdir(bin, 0o755)
		for _, c := range []string{"service", "ifconfig"} {
			_ = os.WriteFile(filepath.Join(bin, c), []byte("#!/bin/sh\necho \""+c+" $*\" >> "+log+"\n"), 0o755)
		}
		text := strings.NewReplacer("/var/unbound/conf.d/jailops.conf", conf, "/var/db/jailops-priv/host/dns-resolver-addrs.json", rec).Replace(string(b))
		script := filepath.Join(dir, "pre-deinstall")
		_ = os.WriteFile(script, []byte(text), 0o644)
		cmd := exec.Command(sh, script, "jailops-0.9.8")
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		if upgrade {
			cmd.Env = append(cmd.Env, "PKG_UPGRADE=true")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		_, confErr := os.Stat(conf)
		_, recErr := os.Stat(rec)
		calls, _ := os.ReadFile(log)
		if upgrade {
			if confErr != nil || recErr != nil || len(calls) != 0 {
				t.Errorf("an upgrade cleaned up: %v %v %q", confErr, recErr, calls)
			}
			continue
		}
		if !os.IsNotExist(confErr) || !os.IsNotExist(recErr) || !strings.Contains(string(calls), "ifconfig lo0 inet6 2001:db8:77:1::1 -alias") ||
			!strings.Contains(string(calls), "ifconfig lo0 inet6 2001:db8:77:2::1 -alias") || !strings.Contains(string(calls), "service local_unbound restart") {
			t.Errorf("a removal did not clean up: %v %v %q", confErr, recErr, calls)
		}
	}
}
