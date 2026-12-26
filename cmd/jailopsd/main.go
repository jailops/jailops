// Command jailopsd is the per-host JailOps daemon: API, authentication, state,
// reconcile and operations. It runs unprivileged and reaches the system
// through jailops-priv.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"jailops.net/jailops/internal/daemon"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

// modList is a repeatable, comma separated flag.
type modList []string

func (l *modList) String() string { return strings.Join(*l, ",") }
func (l *modList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func run(args []string) int {
	fs := flag.NewFlagSet("jailopsd", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath, "path of the configuration file")
	dev := fs.Bool("dev", false, "development: run the privileged operations in process (needs root)")
	checkOnly := fs.Bool("check-config", false, "validate the configuration and exit")
	forceWeb := fs.Bool("web", false, "serve the web console, whatever web.enabled says (it is off by default); with no TLS listener configured it opens :39110")
	noWeb := fs.Bool("no-web", false, "serve no web console, whatever web.enabled says (the API is unchanged)")
	var appliance modList
	fs.Var(&appliance, "appliance-modules", "host management modules rc.conf turns on (jailops_appliance; the rc script passes it), added to host.manage.modules; \"all\" is every module. The helper's own list decides what it changes")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: jailopsd [flags]\n       jailopsd version | --version\n       jailopsd restore-state [-config FILE] [-replace] DIR | -from-node [ID]\n\nflags:\n")
		fs.PrintDefaults()
	}
	if len(args) > 0 && args[0] == "restore-state" {
		return restoreState(args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Println("jailopsd", version)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *forceWeb && *noWeb {
		fmt.Fprintln(os.Stderr, "jailopsd: -web and -no-web exclude each other")
		return 2
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if *checkOnly {
		cfg, err := daemon.Load(*cfgPath)
		if err == nil {
			cfg, err = daemon.ApplyAppliance(daemon.ApplyWebOverride(cfg, *forceWeb, *noWeb), appliance)
		}
		if err == nil {
			err = cfg.CheckListeners()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "jailopsd:", err)
			return 1
		}
		fmt.Println("configuration is valid")
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// SIGHUP is ignored: the configuration is read at start.
	signal.Ignore(syscall.SIGHUP)
	if err := daemon.Run(ctx, daemon.Options{ConfigPath: *cfgPath, Dev: *dev, Version: version, ForceWeb: *forceWeb, NoWeb: *noWeb, ApplianceModules: appliance}); err != nil {
		fmt.Fprintln(os.Stderr, "jailopsd:", err)
		return 1
	}
	return 0
}
