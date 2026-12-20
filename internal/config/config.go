// Package config defines the typed configuration for the scan daemon. It is
// deliberately small: source, scan range, logging. Nothing else lives here.
package config

import (
	"fmt"
	"strings"

	"go.lumeweb.com/lbry-claimer/internal/logging"
)

const Version = 1

type Config struct {
	Version int            `yaml:"version"`
	Source  SourceConfig   `yaml:"source"`
	Scan    ScanConfig     `yaml:"scan"`
	Logging logging.Config `yaml:"logging"`
}

type SourceConfig struct {
	// Type is mempool or fixture.
	Type    string `yaml:"type"`
	BaseURL string `yaml:"base_url"`
	Dir     string `yaml:"dir"`
	Retries int    `yaml:"retries"`
}

type ScanConfig struct {
	// Start is the height to begin from, and only when the output directory
	// holds no verified range. Negative means unset, in which case a cold run
	// begins at genesis and a warm run resumes above its last verified range.
	// A start above genesis needs a verified range immediately below it.
	Start int64 `yaml:"start"`
	// Depth is how many blocks go into one range directory. It is not an
	// offset from the tip: beginning near the tip would drop the spend state
	// for claims created earlier.
	Depth   int64  `yaml:"depth"`
	Poll    int64  `yaml:"poll"`
	DataDir string `yaml:"data_dir"`
	// Verify re-reads and checks every range the daemon writes.
	Verify bool `yaml:"verify"`
	// Floor is the height this run started from, recorded so a later check can
	// tell a complete chain from one whose early ranges were lost. Negative
	// means unset, and the floor check is then skipped.
	Floor int64 `yaml:"floor"`
}

func Default() *Config {
	return &Config{
		Version: Version,
		Source: SourceConfig{
			Type:    "mempool",
			BaseURL: "https://mempool.lbry.org",
			Retries: 4,
		},
		Scan: ScanConfig{
			Start:   -1,
			Depth:   100,
			Poll:    30,
			DataDir: "data",
			Verify:  true,
			Floor:   -1,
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
	if c.Scan.Depth <= 0 {
		return fmt.Errorf("scan.depth: got %d, want > 0", c.Scan.Depth)
	}
	if c.Scan.Poll < 1 {
		return fmt.Errorf("scan.poll: got %d, want >= 1 second", c.Scan.Poll)
	}
	if strings.TrimSpace(c.Scan.DataDir) == "" {
		return fmt.Errorf("scan.data_dir: required")
	}
	if err := c.Logging.Validate(); err != nil {
		return err
	}
	return nil
}
