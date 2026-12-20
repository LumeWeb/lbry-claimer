// Command lbry-claimer runs the scan daemon. With no subcommand it starts the
// daemon; the other subcommands are kept for one-off runs and checks.
// Shared flags may be written before or after the subcommand.
//
//	lbry-claimer [--config FILE]                 run the daemon (default)
//	lbry-claimer daemon [--config FILE]         run the daemon
//	lbry-claimer scan --from H [--to H] [--data DIR] [--config FILE]
//	lbry-claimer verify --dir DIR [--config FILE]
//	lbry-claimer verify-chain --dir DIR [--floor HEIGHT] [--config FILE]
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/urfave/cli/v3"
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/daemon"
	"go.lumeweb.com/lbry-claimer/internal/logging"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.uber.org/zap"
)

// exitUsage is the code for a command line the parser cannot understand. A
// config or runtime failure is 1; help is 0.
const exitUsage = 2

// appName is the program name. urfave/cli expects osArgs to include it, so the
// subcommand list is passed with this in front.
const appName = "lbry-claimer"

func main() {
	os.Exit(runMain(os.Args[1:]))
}

// runMain builds the CLI and dispatches. The daemon runs when no subcommand
// is named, so bare flags still start it. A help flag goes to the root command
// and lists the subcommands rather than showing the daemon's own help.
//
// An unknown command never reaches the error handling below. urfave/cli exits
// the process itself with status 3, so the name check catches it first and
// reports it as exit 2. A missing required flag does return an error, but only
// when help was not also asked for: with --help, urfave shows the help and
// returns no error, which is the right result for a help request.
func runMain(args []string) int { return runMainWriters(args, os.Stdout, os.Stderr) }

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
		var ue *usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(stderr, "%s: %s\n", appName, ue.Error())
			return exitUsage
		}
		fmt.Fprintf(stderr, "%s: %v\n", appName, err)
		return 1
	}
	return 0
}

// usageError marks a command line the parser accepted but the command cannot
// run without. It exits 2 rather than 1 so a caller can tell a bad invocation
// from a failed run.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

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
// scan --from 1" would fail on --config at the root. Moving the subcommand to
// the front lets shared flags appear on either side of it.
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

// writer resolves the stream a command prints to. urfave/cli propagates the
// root's writer to subcommands, so one indirection covers every command and
// lets tests capture output. Errors are printed by runMainWriters, which
// already holds the stderr it was given.
func writer(cmd *cli.Command) io.Writer {
	if r := cmd.Root(); r != nil && r.Writer != nil {
		return r.Writer
	}
	return os.Stdout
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
			"and a proof placing every event in the block it came from.\n\n" +
			"A range verifies on its own. verify-chain checks that the ranges on\n" +
			"disk form one unbroken sequence from their first block to their last.\n" +
			"Adding --floor also requires the sequence to begin at that height,\n" +
			"which is the difference between contiguous and complete.\n\n" +
			"With no subcommand, lbry-claimer runs the daemon, which follows the source\n" +
			"tip and writes a range as blocks arrive.\n\n" +
			"Configuration is an optional YAML file, then LBRY_CLAIMER_* environment\n" +
			"variables. Double underscores nest a key, so\n" +
			"LBRY_CLAIMER_LOGGING__LEVEL=debug sets logging.level.",
		Commands: []*cli.Command{
			daemonCommand(),
			scanCommand(),
			verifyCommand(),
			verifyChainCommand(),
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

func scanCommand() *cli.Command {
	return &cli.Command{
		Name:  "scan",
		Usage: "write one range and exit",
		Flags: append(sharedFlags(),
			// HideDefault suppresses the "(default: 0)" urfave would otherwise
			// render for an unset int. There is no default: --from is required.
			&cli.Int64Flag{Name: "from", Usage: "first block height, inclusive (required)", HideDefault: true},
			&cli.Int64Flag{Name: "to", Usage: "last block height, inclusive", DefaultText: "source tip"},
			&cli.StringFlag{Name: "data", Usage: "where to write the range", DefaultText: "scan.data_dir"},
		),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.IsSet("from") {
				return &usageError{"--from is required"}
			}
			return withSetup(ctx, cmd, func(ctx context.Context, cfg *config.Config, lv logging.Leveled) error {
				return runScan(ctx, cfg, lv, cmd)
			})
		},
	}
}

func verifyCommand() *cli.Command {
	return &cli.Command{
		Name:  "verify",
		Usage: "check one range directory",
		Flags: append(sharedFlags(),
			&cli.StringFlag{Name: "dir", Usage: "range directory (required)"},
		),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.IsSet("dir") {
				return &usageError{"--dir is required"}
			}
			// through withSetup so --config is honoured here too. It has nothing
			// config-driven to do, but a broken config file must fail the same
			// way on every subcommand rather than being silently skipped.
			return withSetup(ctx, cmd, func(_ context.Context, _ *config.Config, _ logging.Leveled) error {
				m, err := scan.Verify(cmd.String("dir"))
				if err != nil {
					return err
				}
				w := writer(cmd)
				fmt.Fprintf(w, "ok %d..%d: %d headers, %d events, %d proofs\n",
					m.From, m.To, m.HeaderCount, m.EventCount, m.ProofCount)
				fmt.Fprintf(w, "header_root %s\nevent_root  %s\ntip         %s\n",
					m.HeaderRoot, m.EventRoot, m.TipHash)
				return nil
			})
		},
	}
}

// verifyChainCommand checks that the ranges under a directory form one
// continuous chain. A deleted or gapped range directory fails here even though
// each remaining range still verifies on its own.
//
// With --floor, or scan.floor in config, the check also requires the chain to
// begin at that height, which is the difference between contiguous and
// complete.
func verifyChainCommand() *cli.Command {
	return &cli.Command{
		Name:  "verify-chain",
		Usage: "check that the ranges under a directory form one chain",
		Flags: append(sharedFlags(),
			&cli.StringFlag{Name: "dir", Usage: "directory holding the ranges (required)"},
			&cli.Int64Flag{Name: "floor", Usage: "require the chain to begin at this height", DefaultText: "scan.floor"},
		),
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if !cmd.IsSet("dir") {
				return &usageError{"--dir is required"}
			}
			return withSetup(ctx, cmd, func(_ context.Context, cfg *config.Config, _ logging.Leveled) error {
				// Config is read before the floor is resolved, so a broken config
				// fails whether or not --floor was given. Reading it only in the
				// else branch made the same bad file exit 1 without --floor and 0
				// with it.
				//
				// An unset --floor must not read as height 0, which would demand
				// the chain begin at genesis. IsSet distinguishes "not given"
				// from "given as 0", and only a given value beats the config.
				floor := cfg.Scan.Floor
				if cmd.IsSet("floor") {
					floor = cmd.Int64("floor")
				}
				var (
					rep *scan.ChainReport
					err error
				)
				if floor >= 0 {
					rep, err = scan.VerifyChainFloor(cmd.String("dir"), floor)
				} else {
					rep, err = scan.VerifyChain(cmd.String("dir"))
				}
				if err != nil {
					return err
				}
				w := writer(cmd)
				fmt.Fprintf(w, "chain ok %d..%d: %d ranges, %d headers, %d events, %d proofs\n",
					rep.From, rep.To, rep.Ranges, rep.Headers, rep.Events, rep.Proofs)
				if floor >= 0 {
					fmt.Fprintf(w, "floor     %d\n", floor)
				}
				return nil
			})
		},
	}
}

func runScan(ctx context.Context, cfg *config.Config, lv logging.Leveled, cmd *cli.Command) error {
	from := cmd.Int64("from")
	to := cmd.Int64("to")
	src, err := daemon.Source(cfg)
	if err != nil {
		return err
	}
	if to <= 0 {
		if to, err = src.TipHeight(ctx); err != nil {
			return fmt.Errorf("tip height: %w", err)
		}
	}
	if to < from {
		return fmt.Errorf("--to %d is before --from %d", to, from)
	}
	out := cmd.String("data")
	if out == "" {
		out = cfg.Scan.DataDir
	}

	// A mid-history start would drop every spend of a claim created earlier,
	// so require a verified range immediately below it.
	ranges, err := scan.VerifiedRanges(out)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read output directory: %w", err)
	}
	var prevTo int64 = -1
	if n := len(ranges); n > 0 {
		prevTo = ranges[n-1].To
	}
	if err := scan.RequireStart(from, prevTo, cfg.Source.Type == "fixture"); err != nil {
		return err
	}
	var seedEvents []chain.Event
	for _, rg := range ranges {
		if rg.To >= from {
			continue
		}
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			return fmt.Errorf("seed %s: %w", rg.Dir, err)
		}
		seedEvents = append(seedEvents, ev...)
	}

	log := lv.Logger.With(zap.String("component", "scan"))
	scanner := scan.New(src)
	scanner.Seed(seedEvents)
	res, err := scanner.Scan(ctx, from, to)
	if err != nil {
		return err
	}
	// Write into a range directory, the same shape the daemon writes. A flat
	// directory here would verify on its own but be invisible to
	// verify-chain, which derives heights from the directory name.
	dir := scan.RangeDir(out, from, to)
	m, err := scan.Write(dir, res)
	if err != nil {
		return err
	}
	log.Info("range written",
		zap.Int64("from", m.From), zap.Int64("to", m.To),
		zap.Int("headers", m.HeaderCount), zap.Int("events", m.EventCount),
		zap.Int("proofs", m.ProofCount), zap.String("dir", dir),
	)
	w := writer(cmd)
	fmt.Fprintf(w, "scanned %d..%d: %d headers, %d events, %d proofs\n",
		m.From, m.To, m.HeaderCount, m.EventCount, m.ProofCount)
	fmt.Fprintf(w, "wrote %s\n", dir)
	fmt.Fprintf(w, "header_root %s\nevent_root  %s\ntip         %s\n",
		m.HeaderRoot, m.EventRoot, m.TipHash)
	return nil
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
