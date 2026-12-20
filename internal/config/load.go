package config

import (
	"fmt"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/parsers/yaml"
	env "github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

const defaultEnvPrefix = "LBRY_CLAIMER_"

type LoadOptions struct {
	// File is the optional YAML config path.
	File string
	// EnvPrefix is the environment variable prefix. Empty uses LBRY_CLAIMER_.
	EnvPrefix string
	// Environ is the environment accessor. Empty uses os.Environ.
	Environ func() []string
}

// Load reads defaults, then the optional YAML file, then environment
// overrides. Environment variables use double underscores for nesting:
//
//	LBRY_CLAIMER_SOURCE__BASE_URL=https://example
//	LBRY_CLAIMER_LOGGING__LEVEL=debug
func Load(opts LoadOptions) (*Config, error) {
	k := koanf.New(".")

	if strings.TrimSpace(opts.File) != "" {
		if err := k.Load(file.Provider(opts.File), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("load %s: %w", opts.File, err)
		}
	}

	prefix := opts.EnvPrefix
	if prefix == "" {
		prefix = defaultEnvPrefix
	}
	envProvider := env.Provider(".", env.Opt{
		Prefix: prefix,
		TransformFunc: func(key, value string) (string, any) {
			key = strings.TrimPrefix(key, prefix)
			key = strings.ToLower(key)
			key = strings.ReplaceAll(key, "__", ".")
			return key, value
		},
		EnvironFunc: opts.Environ,
	})
	if err := k.Load(envProvider, nil); err != nil {
		return nil, fmt.Errorf("load env: %w", err)
	}

	cfg := Default()
	dc := &mapstructure.DecoderConfig{
		ErrorUnused:      true,
		WeaklyTypedInput: true,
		TagName:          "yaml",
	}
	if err := k.UnmarshalWithConf("", cfg, koanf.UnmarshalConf{Tag: "yaml", DecoderConfig: dc}); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}
