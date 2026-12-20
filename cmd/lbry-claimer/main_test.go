package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/config"
)

// TestConfigPrecedence checks the layering the CLI relies on: defaults, then
// the YAML file, then environment overrides.
func TestConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := "version: 1\nsource:\n  type: mempool\n  base_url: https://yaml.example\nscan:\n  data_dir: /from/yaml\n  depth: 7\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}

	// Defaults only.
	cfg, err := config.Load(config.LoadOptions{Environ: func() []string { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.BaseURL != "https://mempool.lbry.org" || cfg.Scan.Depth != 100 {
		t.Fatalf("defaults = %+v", cfg)
	}

	// YAML overrides the defaults.
	cfg, err = config.Load(config.LoadOptions{File: path, Environ: func() []string { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.BaseURL != "https://yaml.example" || cfg.Scan.Depth != 7 || cfg.Scan.DataDir != "/from/yaml" {
		t.Fatalf("yaml = %+v", cfg)
	}

	// Environment overrides the YAML file.
	env := []string{"LBRY_CLAIMER_SOURCE__BASE_URL=https://env.example", "LBRY_CLAIMER_SCAN__DEPTH=3"}
	cfg, err = config.Load(config.LoadOptions{File: path, Environ: func() []string { return env }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.BaseURL != "https://env.example" {
		t.Fatalf("env did not override yaml base url: %q", cfg.Source.BaseURL)
	}
	if cfg.Scan.Depth != 3 {
		t.Fatalf("env did not override yaml depth: %d", cfg.Scan.Depth)
	}
	if cfg.Scan.DataDir != "/from/yaml" {
		t.Fatalf("unset env key lost the yaml value: %q", cfg.Scan.DataDir)
	}
}

func TestConfigMissingFile(t *testing.T) {
	if _, err := config.Load(config.LoadOptions{
		File:    filepath.Join(t.TempDir(), "absent.yaml"),
		Environ: func() []string { return nil },
	}); err == nil {
		t.Fatal("expected an error for a missing config file")
	}
}

// TestCommandsAreDispatched checks every subcommand is reachable and that the
// CLI does not silently accept an unknown one. urfave/cli shows help and
// returns no error for a bad command line, which would exit 0.
func TestCommandsAreDispatched(t *testing.T) {
	app := newApp(io.Discard, io.Discard)
	for _, name := range []string{"daemon", "scan", "verify", "verify-chain"} {
		if !knownCommand(app, name) {
			t.Errorf("%q is not a command", name)
		}
	}
	for _, name := range []string{"help", "-h", "--help"} {
		if !isHelp(name) {
			t.Errorf("%q should be treated as help", name)
		}
		if knownCommand(app, name) {
			t.Errorf("%q should not be a command", name)
		}
	}
	if knownCommand(app, "bogus") {
		t.Error("knownCommand accepted a bogus command")
	}
}

// TestUnknownCommandExitsTwo pins the code a caller sees for a command that
// does not exist. Zero would read as success.
func TestUnknownCommandExitsTwo(t *testing.T) {
	if code := runMain([]string{"bogus"}); code != exitUsage {
		t.Fatalf("runMain(bogus) = %d, want %d", code, exitUsage)
	}
}

// TestMissingRequiredFlagsExitTwo pins the code for a subcommand run without
// the flags it cannot work without.
func TestMissingRequiredFlagsExitTwo(t *testing.T) {
	for _, args := range [][]string{
		{"scan"},
		{"verify"},
		{"verify-chain"},
	} {
		if code := runMain(args); code != exitUsage {
			t.Errorf("runMain(%v) = %d, want %d", args, code, exitUsage)
		}
	}
}

// TestHelpExitsZero pins that asking for help is not a failure.
func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		if code := runMain(args); code != 0 {
			t.Errorf("runMain(%v) = %d, want 0", args, code)
		}
	}
}

// TestLeadingHelpListsCommands pins that a leading help flag asks about the
// program, not about the daemon. Prepending "daemon" to every leading flag made
// "lbry-claimer --help" print the daemon's help and never list the subcommands.
func TestLeadingHelpListsCommands(t *testing.T) {
	app := newApp(io.Discard, io.Discard)
	// The daemon default applies to flags that are not help.
	for _, args := range [][]string{{"--config", "/nope.yaml"}, {"--log-level", "debug"}} {
		if args[0][0] != '-' || isHelp(args[0]) {
			t.Fatalf("test premise broken for %v", args)
		}
	}
	if isHelp("--config") {
		t.Error("isHelp accepted --config")
	}
	for _, h := range []string{"-h", "--help", "help"} {
		if !isHelp(h) {
			t.Errorf("isHelp rejected %q", h)
		}
	}
	// The root command must be reachable, which is what lists the commands.
	if app.Command("daemon") == nil || app.Command("scan") == nil {
		t.Error("subcommands missing from the app")
	}
}

// TestLeadingSharedFlagWithHelpExitsZero pins that a shared flag written before
// --help does not turn a help request into a failure. The root command defined
// no flags, so urfave parsed "--log-level debug" against the root, rejected it
// as undefined, and exited 1 without ever reaching the help flag. The shared
// flags are now attached to the root as well, so the flag parses and help runs.
func TestLeadingSharedFlagWithHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{
		{"--log-level", "debug", "--help"},
		{"--config", "/nope.yaml", "--help"},
		{"--log-format", "console", "--help"},
	} {
		var out, errb bytes.Buffer
		if code := runMainWriters(args, &out, &errb); code != 0 {
			t.Errorf("runMain(%v) = %d, want 0; stderr: %s", args, code, errb.String())
		}
		if !strings.Contains(out.String(), "COMMANDS:") {
			t.Errorf("runMain(%v) did not list the commands; got %q", args, out.String())
		}
	}
}

// TestUnknownLeadingFlagStillFails pins that attaching the shared flags to the
// root did not make the root accept arbitrary flags. An unknown leading flag is
// still a usage error, not a silent help request.
func TestUnknownLeadingFlagStillFails(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMainWriters([]string{"--bogus", "--help"}, &out, &errb); code != 1 {
		t.Errorf("runMain(--bogus --help) = %d, want 1", code)
	}
}

// TestEverySubcommandHonorsConfig pins that a broken config file fails the
// same way on every subcommand. verify used to skip config entirely, so it
// exited 0 while daemon exited 1 on the same file, and verify-chain read config
// only in the branch where --floor was absent, giving 1 without it and 0 with.
func TestEverySubcommandHonorsConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	for _, args := range [][]string{
		{"daemon", "--config", missing},
		{"scan", "--from", "1", "--config", missing},
		{"verify", "--dir", t.TempDir(), "--config", missing},
		{"verify-chain", "--dir", t.TempDir(), "--config", missing},
		{"verify-chain", "--dir", t.TempDir(), "--floor", "1", "--config", missing},
	} {
		var out, errb bytes.Buffer
		if code := runMainWriters(args, &out, &errb); code != 1 {
			t.Errorf("runMain(%v) = %d, want 1 for a missing config", args, code)
		}
	}
}

// TestUnknownCommandNamesTheProgram checks the message and the code together.
// The program name comes from appName, so it cannot drift from the binary.
func TestUnknownCommandNamesTheProgram(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMainWriters([]string{"bogus"}, &out, &errb); code != exitUsage {
		t.Fatalf("runMain(bogus) = %d, want %d", code, exitUsage)
	}
	if !strings.HasPrefix(errb.String(), appName+":") {
		t.Errorf("stderr = %q, want it to start with %q", errb.String(), appName+":")
	}
}

// TestHelpListsCommandsInOutput pins that a leading help flag reaches the root
// command and lists the subcommands. Exit code alone cannot show this: the
// daemon's own help also exits 0.
func TestHelpListsCommandsInOutput(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		var out, errb bytes.Buffer
		if code := runMainWriters(args, &out, &errb); code != 0 {
			t.Errorf("runMain(%v) = %d, want 0", args, code)
		}
		got := out.String()
		if !strings.Contains(got, appName) {
			t.Errorf("runMain(%v) output does not name the program: %q", args, got)
		}
		for _, name := range []string{"daemon", "scan", "verify", "verify-chain"} {
			if !strings.Contains(got, name) {
				t.Errorf("runMain(%v) output is missing %q", args, name)
			}
		}
	}
}

// TestHelpRendersTrueDefaults pins that the help text states the real default.
// urfave renders "(default: 0)" for any unset int flag, which is wrong here:
// --floor falls back to scan.floor and --to falls back to the source tip.
// DefaultText overrides that rendering, and HideDefault drops it where there
// is no default at all.
func TestHelpRendersTrueDefaults(t *testing.T) {
	cases := []struct {
		args    []string
		mustAdd []string
		mustNot []string
	}{
		{
			args:    []string{"verify-chain", "--help"},
			mustAdd: []string{"(default: scan.floor)"},
			mustNot: []string{"(default: 0)"},
		},
		{
			args:    []string{"scan", "--help"},
			mustAdd: []string{"(default: source tip)", "(default: scan.data_dir)"},
			mustNot: []string{"(default: 0)"},
		},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if code := runMainWriters(c.args, &out, &errb); code != 0 {
			t.Errorf("runMain(%v) = %d, want 0", c.args, code)
		}
		got := out.String()
		for _, want := range c.mustAdd {
			if !strings.Contains(got, want) {
				t.Errorf("runMain(%v) help missing %q", c.args, want)
			}
		}
		for _, bad := range c.mustNot {
			if strings.Contains(got, bad) {
				t.Errorf("runMain(%v) help contains %q, which is not the real default", c.args, bad)
			}
		}
	}
}

// TestSplitCommandFindsTheSubcommand pins that a shared flag written before the
// subcommand does not hide the subcommand. urfave parses everything before the
// subcommand against the root command, which defines none of our flags, so the
// dispatcher used to see a leading flag and prepend "daemon", turning
// "lbry-claimer --config prod.yaml scan --from 1" into a daemon invocation with an
// unknown --from.
func TestSplitCommandFindsTheSubcommand(t *testing.T) {
	app := newApp(io.Discard, io.Discard)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"scan", "--from", "1"}, "scan"},
		{[]string{"--config", "/nope.yaml", "scan", "--from", "1"}, "scan"},
		{[]string{"--log-format", "json", "verify", "--dir", "/tmp/x"}, "verify"},
		{[]string{"--config=/nope.yaml", "verify-chain", "--dir", "/tmp/x"}, "verify-chain"},
		{[]string{"--config", "/nope.yaml"}, ""},
		{[]string{"--help"}, ""},
		{nil, ""},
	} {
		got, _ := splitCommand(app, tc.args)
		if got != tc.want {
			t.Errorf("splitCommand(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// TestSharedFlagsBeforeSubcommand checks the same thing end to end. A missing
// config file is a run failure, so exit 1 means --config was accepted and
// parsed; exit 2 would mean the parser never saw the subcommand.
func TestSharedFlagsBeforeSubcommand(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--config", "/nonexistent.yaml", "verify", "--dir", dir},
		{"verify", "--config", "/nonexistent.yaml", "--dir", dir},
		{"--config", "/nonexistent.yaml", "verify-chain", "--dir", dir},
	} {
		var err strings.Builder
		if code := runMainWriters(args, io.Discard, &err); code != 1 {
			t.Errorf("runMainWriters(%v) = %d, want 1: %s", args, code, err.String())
		}
	}
}
