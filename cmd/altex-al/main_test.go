package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/elb1982az-del/Altex-al/agent"
)

// The snapshot must be serializable and must not add fields. Password masking
// itself is config.Redact's contract, covered by config/config_test.go;
// cmd/altex-al only passes its result through to the log line.
func TestConfigSnapshotSerializesRedactedDSN(t *testing.T) {
	redacted := "postgres://altex-al:***@localhost:5432/altex-al?sslmode=disable"
	s := configSnapshot{
		Version:         "test",
		ConfigFileFound: true,
		PGDSN:           redacted,
		PGDSNSource:     "environment variable ALTEX_AL_PG_DSN",
		TrustedProxies:  []string{},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, `"pg_dsn":"`+redacted+`"`) {
		t.Fatalf("snapshot did not serialize the redacted DSN: %s", out)
	}
}

// The shutdown cause must survive the parent context being cancelled first;
// losing it would drop the diagnostic on every graceful stop.
func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// A configuration file written before the rename must keep working: ARTEX_*
// variables are adopted only when the ALTEX_AL_* name is not set.
func TestAdoptLegacyEnv(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://legacy/one")
	t.Setenv("ALTEX_AL_PG_DSN", "")
	adoptLegacyEnv()
	if got := os.Getenv("ALTEX_AL_PG_DSN"); got != "postgres://legacy/one" {
		t.Fatalf("legacy DSN not adopted: %q", got)
	}

	t.Setenv("ARTEX_PG_DSN", "postgres://legacy/two")
	t.Setenv("ALTEX_AL_PG_DSN", "postgres://explicit/two")
	adoptLegacyEnv()
	if got := os.Getenv("ALTEX_AL_PG_DSN"); got != "postgres://explicit/two" {
		t.Fatalf("explicit ALTEX_AL_ value was overwritten: %q", got)
	}
}
