package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"jailops.net/jailops/internal/daemon"
)

const restoreUsage = `usage: jailopsd restore-state [-config FILE] [-replace] DIR
       jailopsd restore-state [-config FILE] -from-node             list the state backups on the node
       jailopsd restore-state [-config FILE] [-replace] -from-node ID

Puts the host's own state back from a state bundle: the database (users, tokens, the audit log, the host's UUID),
seal.key, secrets.key, tls/ and the configuration objects. DIR is a bundle that "jailops backup state dump" wrote;
-from-node takes one from backup.node with the host key (load it first with "jailops backup key import").
Run it as root while jailopsd is stopped. Every file is checked against manifest.json before anything is replaced,
and the replaced files are kept in replaced-<time> of data_dir and state_dir.

flags:
`

// restoreState is `jailopsd restore-state`: it runs without the daemon, which must be stopped.
func restoreState(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("jailopsd restore-state", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", daemon.DefaultConfigPath, "path of the configuration file")
	replace := fs.Bool("replace", false, "restore over a host that has state of its own (its files are kept in replaced-<time>)")
	fromNode := fs.Bool("from-node", false, "take the bundle from the backup node (without ID: list the state backups)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), restoreUsage)
		fs.PrintDefaults()
	}
	// flags and the one argument in any order
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(rest) > 1 || (!*fromNode && len(rest) == 0) {
		fs.Usage()
		return 2
	}
	cfg, err := daemon.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "jailopsd:", err)
		return 1
	}
	o := daemon.StateRestoreOptions{Config: cfg, FromNode: *fromNode, Replace: *replace, Version: version}
	if len(rest) == 1 {
		if *fromNode {
			o.Snapshot = rest[0]
		} else {
			o.Dir = rest[0]
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res, err := daemon.RestoreState(ctx, o)
	if err != nil {
		fmt.Fprintln(stderr, "jailopsd restore-state:", err)
		return 1
	}
	if *fromNode && o.Snapshot == "" {
		printStateBackups(stdout, res)
		return 0
	}
	printRestored(stdout, res)
	return 0
}

func printStateBackups(w io.Writer, res daemon.StateRestoreResult) {
	if len(res.Backups) == 0 {
		fmt.Fprintln(w, "The node has no state backup that the host key opens.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tHOST\tCREATED\t")
	for _, b := range res.Backups {
		mark := ""
		if b.Host == res.CurrentHost {
			mark = "(this host)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", b.Snapshot, b.Host, b.Created.UTC().Format(time.RFC3339), mark)
	}
	_ = tw.Flush()
	fmt.Fprintln(w, "\nRestore one with: jailopsd restore-state -from-node ID")
}

func printRestored(w io.Writer, res daemon.StateRestoreResult) {
	m := res.Manifest
	host := m.HostUUID
	if m.Hostname != "" {
		host += " (" + m.Hostname + ")"
	}
	fmt.Fprintf(w, "Restored the state of host %s: release %s, schema %d, %d files, taken %s.\n", host, m.Release, m.Schema, len(m.Files),
		m.Time.UTC().Format(time.RFC3339))
	for _, d := range res.Replaced {
		fmt.Fprintf(w, "The files it replaced are in %s.\n", d)
	}
	for _, n := range m.Notes {
		fmt.Fprintf(w, "Note: %s.\n", n)
	}
	fmt.Fprintln(w, "\nNext:")
	step := 1
	if res.Reference != "" {
		fmt.Fprintf(w, "  %d. Compare %s with your jailopsd.yaml: the old host's configuration and applied host specifications\n"+
			"     are there for reference and are not applied.\n", step, res.Reference)
		step++
	}
	fmt.Fprintf(w, "  %d. service jailopsd start   (a database of an older release is migrated forward at this start)\n", step)
	fmt.Fprintf(w, "  %d. jailops doctor\n", step+1)
	fmt.Fprintf(w, "  %d. Restore the jails and volumes from their backups: jailops backup list; jailops backup restore\n", step+2)
	fmt.Fprintln(w, "The old host must not run again: two hosts with one identity are not supported.")
}
