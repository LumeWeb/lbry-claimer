// Package config defines the typed configuration for the scan daemon: source,
// durable store location, scan behavior, machine-local state, shipping targets,
// and logging. Nothing else lives here.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.lumeweb.com/lbry-claimer/internal/logging"
)

const Version = 1

type Config struct {
	Version int            `yaml:"version"`
	Source  SourceConfig   `yaml:"source"`
	Store   StoreConfig    `yaml:"store"`
	Scan    ScanConfig     `yaml:"scan"`
	State   StateConfig    `yaml:"state"`
	Targets []TargetConfig `yaml:"targets"`
	Logging logging.Config `yaml:"logging"`
}

type SourceConfig struct {
	// Type is mempool or fixture.
	Type    string `yaml:"type"`
	BaseURL string `yaml:"base_url"`
	Dir     string `yaml:"dir"`
	Retries int    `yaml:"retries"`
}

// StoreConfig owns where committed artifacts live. It is the single source of
// truth and the resume anchor; shipping targets read from it and never write to it.
type StoreConfig struct {
	Dir string `yaml:"dir"`
}

type ScanConfig struct {
	// Start is the height to begin from, and only when the store holds no
	// verified range. Negative means unset, in which case a cold run begins at
	// genesis and a warm run resumes above its last verified range. A start
	// above genesis needs a verified range immediately below it.
	Start int64 `yaml:"start"`
	// Depth is how many blocks go into one range directory. It is not an offset
	// from the tip: beginning near the tip would drop the spend state for claims
	// created earlier.
	Depth  int64 `yaml:"depth"`
	Poll   int64 `yaml:"poll"`
	Verify bool  `yaml:"verify"`
	Floor  int64 `yaml:"floor"`
	// FetchConcurrency bounds how many block fetches are in flight at once
	// within one range. Extraction and the spend index stay ordered by height.
	FetchConcurrency int64 `yaml:"fetch_concurrency"`
}

// StateConfig owns machine-local progress state, such as shipping ledgers. It is
// never part of the durable store and never shipped.
type StateConfig struct {
	Dir string `yaml:"dir"`
}

// TargetConfig declares one shipping destination. Fields beyond type are the
// driver's own options; a declared target missing what its driver needs fails
// validation before any scan work.
type TargetConfig struct {
	Type string `yaml:"type"`
	Name string `yaml:"name"`
	Dir  string `yaml:"dir"`
	Addr string `yaml:"addr"`
}

// Default returns the configuration with every default stated.
func Default() *Config {
	return &Config{
		Version: Version,
		Source: SourceConfig{
			Type:    "mempool",
			BaseURL: "https://mempool.lbry.org",
			Retries: 4,
		},
		Store: StoreConfig{Dir: "data"},
		Scan: ScanConfig{
			Start:            -1,
			Depth:            100,
			Poll:             30,
			Verify:           true,
			Floor:            -1,
			FetchConcurrency: 32,
		},
		Logging: logging.DefaultConfig(),
	}
}

// Validate checks the config before any network or filesystem work. Unknown
// fields are rejected by the loader, not here.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if c.Version != Version {
		return fmt.Errorf("version: got %d, want %d", c.Version, Version)
	}
	switch c.Source.Type {
	case "", "mempool":
		if strings.TrimSpace(c.Source.BaseURL) == "" {
			return fmt.Errorf("source.base_url: required for mempool")
		}
	case "fixture":
		if strings.TrimSpace(c.Source.Dir) == "" {
			return fmt.Errorf("source.dir: required for fixture")
		}
	default:
		return fmt.Errorf("source.type: unsupported %q", c.Source.Type)
	}
	if c.Source.Retries < 0 || c.Source.Retries > 20 {
		return fmt.Errorf("source.retries: got %d, want 0..20", c.Source.Retries)
	}
	if strings.TrimSpace(c.Store.Dir) == "" {
		return fmt.Errorf("store.dir: required")
	}
	if c.Scan.Depth <= 0 {
		return fmt.Errorf("scan.depth: got %d, want > 0", c.Scan.Depth)
	}
	if c.Scan.Poll < 1 {
		return fmt.Errorf("scan.poll: got %d, want >= 1 second", c.Scan.Poll)
	}
	if c.Scan.FetchConcurrency < 1 {
		return fmt.Errorf("scan.fetch_concurrency: got %d, want >= 1", c.Scan.FetchConcurrency)
	}
	for i, t := range c.Targets {
		switch t.Type {
		case "dir":
			if strings.TrimSpace(t.Dir) == "" {
				return fmt.Errorf("targets[%d]: dir required for type dir", i)
			}
		case "http":
			if strings.TrimSpace(t.Dir) == "" {
				return fmt.Errorf("targets[%d]: dir required for type http", i)
			}
			if strings.TrimSpace(t.Addr) == "" {
				return fmt.Errorf("targets[%d]: addr required for type http", i)
			}
		default:
			return fmt.Errorf("targets[%d]: unsupported type %q", i, t.Type)
		}
	}
	seen := make(map[string]int, len(c.Targets))
	for i, t := range c.Targets {
		name := t.TargetName(i)
		if prev, ok := seen[name]; ok {
			return fmt.Errorf("targets[%d]: duplicate name %q, also targets[%d]", i, name, prev)
		}
		seen[name] = i
	}
	if err := c.Logging.Validate(); err != nil {
		return err
	}
	return nil
}

// StateDir resolves machine-local state directory. Empty means the user state
// home: XDG_STATE_HOME when set, otherwise ~/.local/state.
func (c *Config) StateDir() string {
	if strings.TrimSpace(c.State.Dir) != "" {
		return c.State.Dir
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); strings.TrimSpace(xdg) != "" {
		return filepath.Join(xdg, "lbry-claimer")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".lbry-claimer", "state")
	}
	return filepath.Join(home, ".local", "state", "lbry-claimer")
}

// TargetName returns the configured name or a positional default.
func (t TargetConfig) TargetName(index int) string {
	if strings.TrimSpace(t.Name) != "" {
		return t.Name
	}
	return fmt.Sprintf("%s-%d", t.Type, index)
}
