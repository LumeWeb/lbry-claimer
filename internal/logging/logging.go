// Package logging constructs the process logger. It owns zap encoder/level
// setup so no other package needs to know about zapcore.
package logging

import (
	"fmt"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type Config struct {
	Level    string `yaml:"level"`    // debug | info | warn | error
	Format   string `yaml:"format"`   // json | console
	Output   string `yaml:"output"`   // stdout | stderr | a file path
	Sampling bool   `yaml:"sampling"` // sample repeated entries in production
}

func DefaultConfig() Config {
	return Config{
		Level:  "info",
		Format: "json",
		Output: "stdout",
	}
}

func (c Config) Validate() error {
	switch strings.ToLower(c.Level) {
	case "debug", "info", "warn", "warning", "error", "dpanic", "panic", "fatal":
	default:
		return fmt.Errorf("logging.level: unknown level %q", c.Level)
	}
	switch strings.ToLower(c.Format) {
	case "json", "console":
	default:
		return fmt.Errorf("logging.format: unknown format %q", c.Format)
	}
	if strings.TrimSpace(c.Output) == "" {
		return fmt.Errorf("logging.output: must not be empty")
	}
	return nil
}

type Leveled struct {
	Logger *zap.Logger
	Level  zap.AtomicLevel
	Close  func() error
}

// New builds a logger and an atomic level for daemon reload. Output can be
// stdout, stderr, or a file path.
func New(cfg Config) (Leveled, error) {
	if err := cfg.Validate(); err != nil {
		return Leveled{}, err
	}

	level := zap.NewAtomicLevel()
	if err := level.UnmarshalText([]byte(strings.ToLower(cfg.Level))); err != nil {
		return Leveled{}, fmt.Errorf("logging.level: %w", err)
	}

	encoderCfg := zap.NewProductionEncoderConfig()
	encoderCfg.TimeKey = "ts"
	encoderCfg.EncodeTime = zapcore.ISO8601TimeEncoder
	encoderCfg.EncodeDuration = zapcore.StringDurationEncoder

	var encoder zapcore.Encoder
	switch strings.ToLower(cfg.Format) {
	case "console":
		encoderCfg.EncodeLevel = zapcore.CapitalColorLevelEncoder
		encoder = zapcore.NewConsoleEncoder(encoderCfg)
	default:
		encoder = zapcore.NewJSONEncoder(encoderCfg)
	}

	ws, closeFn, err := output(cfg.Output)
	if err != nil {
		return Leveled{}, err
	}
	core := zapcore.NewCore(encoder, ws, level)
	if cfg.Sampling {
		core = zapcore.NewSamplerWithOptions(core, time.Second, 100, 100)
	}
	logger := zap.New(core, zap.AddCaller(), zap.AddStacktrace(zapcore.ErrorLevel))
	return Leveled{Logger: logger, Level: level, Close: closeFn}, nil
}

func output(path string) (zapcore.WriteSyncer, func() error, error) {
	switch strings.ToLower(path) {
	case "stdout":
		return zapcore.Lock(os.Stdout), func() error { return nil }, nil
	case "stderr":
		return zapcore.Lock(os.Stderr), func() error { return nil }, nil
	default:
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, nil, fmt.Errorf("logging.output: %w", err)
		}
		return zapcore.Lock(f), f.Close, nil
	}
}

// Nop returns a logger that discards everything. Use in tests and for commands
// that do not need logging.
func Nop() *zap.Logger { return zap.NewNop() }

// Component returns a logger with a component field.
func Component(l *zap.Logger, name string) *zap.Logger {
	if l == nil {
		return Nop()
	}
	return l.With(zap.String("component", name))
}
