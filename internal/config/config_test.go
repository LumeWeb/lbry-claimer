package config

import (
	"testing"
)

func TestDefaultValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(LoadOptions{Environ: func() []string { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != Version {
		t.Fatalf("version = %d", cfg.Version)
	}
	if cfg.Source.Type != "mempool" || cfg.Source.BaseURL == "" {
		t.Fatalf("source = %+v", cfg.Source)
	}
	if cfg.Scan.Depth <= 0 || cfg.Scan.Poll < 1 {
		t.Fatalf("scan = %+v", cfg.Scan)
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	env := []string{
		"LBRY_CLAIMER_SOURCE__TYPE=fixture",
		"LBRY_CLAIMER_SOURCE__DIR=/tmp/blocks",
		"LBRY_CLAIMER_STORE__DIR=/tmp/out",
		"LBRY_CLAIMER_SCAN__DEPTH=50",
		"LBRY_CLAIMER_LOGGING__LEVEL=debug",
	}
	cfg, err := Load(LoadOptions{EnvPrefix: "LBRY_CLAIMER_", Environ: func() []string { return env }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.Type != "fixture" || cfg.Source.Dir != "/tmp/blocks" {
		t.Fatalf("source = %+v", cfg.Source)
	}
	if cfg.Store.Dir != "/tmp/out" || cfg.Scan.Depth != 50 {
		t.Fatalf("scan = %+v", cfg.Scan)
	}
	if cfg.Logging.Level != "debug" {
		t.Fatalf("logging = %+v", cfg.Logging)
	}
}

func TestLoadRejectsUnknownKey(t *testing.T) {
	env := []string{"LBRY_CLAIMER_NOPE__X=1"}
	if _, err := Load(LoadOptions{EnvPrefix: "LBRY_CLAIMER_", Environ: func() []string { return env }}); err == nil {
		t.Fatal("expected unknown key error")
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	c := Default()
	c.Scan.Depth = 0
	if err := c.Validate(); err == nil {
		t.Fatal("expected depth error")
	}
	c = Default()
	c.Scan.Poll = 0
	if err := c.Validate(); err == nil {
		t.Fatal("expected poll error")
	}
	c = Default()
	c.Source.Type = "nope"
	if err := c.Validate(); err == nil {
		t.Fatal("expected source type error")
	}
	c = Default()
	c.Source.Type = "fixture"
	if err := c.Validate(); err == nil {
		t.Fatal("expected fixture dir error")
	}
}

func TestValidateRejectsDuplicateTargetNames(t *testing.T) {
	cfg := Default()
	cfg.Targets = []TargetConfig{
		{Type: "dir", Name: "same", Dir: "a"},
		{Type: "dir", Name: "same", Dir: "b"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected duplicate name rejection")
	}
}
