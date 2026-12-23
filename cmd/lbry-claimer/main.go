// Command lbry-claimer runs the scan daemon. It is the producer: it reads
// blocks, writes ranges, and verifies what it wrote. With no subcommand it
// starts the daemon. Shared flags may be written before or after a subcommand.
//
//	lbry-claimer [--config FILE]                 run the daemon (default)
//	lbry-claimer daemon [--config FILE]         run the daemon
//	lbry-claimer target-setup [NAME]            configure declared targets
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/urfave/cli/v3"
	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/daemon"
	"go.lumeweb.com/lbry-claimer/internal/logging"
	"go.lumeweb.com/lbry-claimer/internal/targets"
	"go.uber.org/zap"
)

// exitUsage is the code for a command line the parser cannot understand. A
// config or runtime failure is 1; help is 0.
const exitUsage = 2

// appName is the program name. urfave/cli expects osArgs to include it, so the
// subcommand list is passed with this in front.
const appName = "lbry-claimer"

func main() {
	// The daemon's live heap grows with verified coverage on long runs. Cap the
	// runtime below the ceiling the environment grants — the cgroup limit when
	// there is one, total system memory otherwise — so reclamation happens while
	// memory is still reclaimable rather than at the edge of physical memory.
	if _, err := setMemoryCeiling(memlimit.ApplyFallback(memlimit.FromCgroup, memlimit.FromSystem)); err != nil {
		fmt.Fprintln(os.Stderr, appName+": memory ceiling unavailable: "+err.Error())
	}
	os.Exit(runMain(os.Args[1:]))
}

// runMain builds the CLI and dispatches. The daemon runs when no subcommand
// is named, so bare flags still start it. A help flag goes to the root command
// and lists the subcommands rather than showing the daemon's own help.
//
// An unknown command never reaches the error handling below. urfave/cli exits
// the process itself with status 3, so the name check catches it first and
// reports it as exit 2.
func runMain(args []string) int { return runMainWriters(args, os.Stdout, os.Stderr) }

// The ceiling ratio leaves room for memory the runtime does not count as heap,
// such as the trie database caches; the minimum keeps tiny ceilings from
// starving the collector.
const (
	memoryCeilingRatio = 0.8
	minMemoryCeiling   = int64(512) << 20
)

// setMemoryCeiling applies the ratio to the provider's ceiling and returns the
// resulting limit. The provider chain is caller-chosen so tests can pin each
// branch without touching the real environment.
func setMemoryCeiling(provider memlimit.Provider) (int64, error) {
	return memlimit.Set(
		memlimit.WithRatio(memoryCeilingRatio),
		memlimit.WithMin(minMemoryCeiling),
		memlimit.WithProvider(provider),
	)
}

// runMainWriters is runMain with the output streams supplied, so tests can
// capture what a command prints instead of only its exit code.
func runMainWriters(args []string, stdout, stderr io.Writer) int {
	app := newApp(stdout, stderr)
	name, rest := splitCommand(app, args)
	switch {
	case name == "" && !hasHelpFlag(args):
		// Flags only: the daemon is the default command.
		args = append([]string{"daemon"}, args...)
	case name != "" && isHelp(name):
		// "help [command]" is passed through as typed.
	case name != "" && knownCommand(app, name):
		args = append([]string{name}, rest...)
	case name != "":
		fmt.Fprintf(stderr, "%s: unknown command %s\n", appName, name)
		return exitUsage
	}
	argv := append([]string{appName}, args...)
	if err := app.Run(context.Background(), argv); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", appName, err)
		return 1
	}
	return 0
}

func knownCommand(app *cli.Command, name string) bool {
	for _, c := range app.Commands {
		if c.Name == name {
			return true
		}
	}
	return false
}

// splitCommand returns the subcommand named in args, and the remaining
// arguments in their original order.
//
// urfave parses everything written before the subcommand against the root
// command, which defines none of our flags, so "lbry-claimer --config prod.yaml
// daemon" would fail on --config at the root. Moving the subcommand to the
// front lets shared flags appear on either side of it.
func splitCommand(app *cli.Command, args []string) (string, []string) {
	takesValue := make(map[string]bool)
	for _, c := range append([]*cli.Command{app}, app.Commands...) {
		for _, f := range c.Flags {
			_, isBool := f.(*cli.BoolFlag)
			for _, n := range f.Names() {
				takesValue[n] = !isBool
			}
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return a, rest
		}
		if strings.Contains(a, "=") {
			continue // --name=value consumes no following argument
		}
		if takesValue[strings.TrimLeft(a, "-")] {
			i++
		}
	}
	return "", args
}

// hasHelpFlag reports whether a help flag was asked for anywhere in args.
func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func isHelp(name string) bool {
	return name == "help" || name == "-h" || name == "--help"
}

// newApp builds the command tree. The streams are parameters so tests can
// capture output; production passes os.Stdout and os.Stderr.
func newApp(stdout, stderr io.Writer) *cli.Command {
	// The shared flags are attached to the root as well as to each subcommand.
	// urfave parses everything written before the subcommand against the root,
	// which defines no flags, so "lbry-claimer --log-level debug --help" failed
	// on the unknown flag and exited 1 instead of showing help. The root does
	// not run these flags; splitCommand moves the subcommand to the front so a
	// shared flag still reaches the command that reads it.
	return &cli.Command{
		Name:      appName,
		Usage:     "read LBRY blocks and record their claim events",
		UsageText: appName + " [command] [flags]",
		Writer:    stdout,
		ErrWriter: stderr,
		Flags:     sharedFlags(),
		Description: "lbry-claimer reads LBRY blocks from a source and records the claim\n" +
			"events inside them. Each run covers one contiguous block range and\n" +
			"writes it to its own directory: the block headers, the claim events,\n" +
			"a proof placing every event in the block it came from, and query views\n" +
			"rebuilt from every verified event.\n\n" +
			"Every range is verified as it is written. At startup the daemon checks\n" +
			"that the ranges already on disk form one unbroken chain, so a deleted or\n" +
			"gapped range stops it instead of being resumed over.\n\n" +
			"With no subcommand, lbry-claimer runs the daemon, which follows the source\n" +
			"tip and writes a range as blocks arrive.\n\n" +
			"Configuration is an optional YAML file, then LBRY_CLAIMER_* environment\n" +
			"variables. Double underscores nest a key, so\n" +
			"LBRY_CLAIMER_LOGGING__LEVEL=debug sets logging.level.",
		Commands: []*cli.Command{
			daemonCommand(),
			targetSetupCommand(),
		},
	}
}

// sharedFlags are the flags every subcommand accepts. They are attached to each
// subcommand rather than the root so they can follow the subcommand name, which
// is how the CLI has always been invoked.
func sharedFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "config", Usage: "YAML config file"},
		&cli.StringFlag{Name: "log-level", Usage: "logging level (debug, info, warn, error)"},
		&cli.StringFlag{Name: "log-format", Usage: "logging format (json or console)"},
	}
}

func daemonCommand() *cli.Command {
	return &cli.Command{
		Name:  "daemon",
		Usage: "follow the source tip and write a range as blocks arrive",
		Flags: sharedFlags(),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return withSetup(ctx, cmd, func(ctx context.Context, cfg *config.Config, lv logging.Leveled) error {
				src, err := daemon.Source(cfg)
				if err != nil {
					return err
				}
				log := lv.Logger.With(zap.String("component", "daemon"))
				return daemon.New(cfg, log, src).Run(ctx)
			})
		},
	}
}

// targetSetupCommand configures the declared shipping targets once. An optional
// name limits it to one target. Drivers that need a terminal take it over here;
// the daemon refuses to start with a target that cannot be configured.
func targetSetupCommand() *cli.Command {
	return &cli.Command{
		Name:      "target-setup",
		Usage:     "configure declared shipping targets once, interactively where needed",
		ArgsUsage: "[NAME]",
		Flags:     sharedFlags(),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return withSetup(ctx, cmd, func(ctx context.Context, cfg *config.Config, lv logging.Leveled) error {
				ts, err := daemon.BuildTargets(cfg)
				if err != nil {
					return err
				}
				filter := cmd.Args().First()
				for _, t := range ts {
					if filter != "" && t.Name() != filter {
						continue
					}
					if err := t.Setup(ctx, targets.Stdio()); err != nil {
						return err
					}
					lv.Logger.Info("target configured", zap.String("target", t.Name()))
				}
				return nil
			})
		},
	}
}

// withSetup loads config and logging, applies the logging overrides, installs
// signal handling, and runs fn.
func withSetup(ctx context.Context, cmd *cli.Command, fn func(context.Context, *config.Config, logging.Leveled) error) error {
	cfg, err := config.Load(config.LoadOptions{File: cmd.String("config")})
	if err != nil {
		return err
	}
	if lvl := cmd.String("log-level"); lvl != "" {
		cfg.Logging.Level = lvl
	}
	if format := cmd.String("log-format"); format != "" {
		cfg.Logging.Format = format
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		return err
	}
	defer func() { _ = lv.Close() }()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx, cfg, lv)
}
