package logging

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestNewValidatesConfig(t *testing.T) {
	if err := (Config{Level: "nope", Format: "json", Output: "stdout"}).Validate(); err == nil {
		t.Fatal("expected invalid level error")
	}
	if err := (Config{Level: "info", Format: "nope", Output: "stdout"}).Validate(); err == nil {
		t.Fatal("expected invalid format error")
	}
	if err := (Config{Level: "info", Format: "json", Output: ""}).Validate(); err == nil {
		t.Fatal("expected empty output error")
	}
}

func TestNew(t *testing.T) {
	lv, err := New(Config{Level: "debug", Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	if lv.Logger == nil || lv.Level.Level() != zap.DebugLevel {
		t.Fatalf("unexpected logger/level: %v %v", lv.Logger, lv.Level.Level())
	}
}

func TestComponent(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	log := Component(zap.New(core), "archive")
	log.Info("hello", zap.Int("n", 1))
	entries := logs.All()
	if len(entries) != 1 {
		t.Fatalf("entries = %d", len(entries))
	}
	if got := entries[0].ContextMap()["component"]; got != "archive" {
		t.Fatalf("component = %v", got)
	}
}
