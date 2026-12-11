package privacylint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDirCatchesForbiddenKeys(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import (
	"context"
	"log/slog"

	"github.com/Busnes-app/ky-primitives/logging"
)

var badField = logging.DeclareString("username")

type srv struct{ logger *slog.Logger }

func (s *srv) handle(ctx context.Context, ip, email, ua, pw string) {
	slog.Info("bad", "remote_ip", ip, "user_id", "u_1")
	s.logger.Error("bad2", "email", email)
	slog.Default().WarnContext(ctx, "bad3", slog.String("user_agent", ua))
	s.logger.With("component", "auth").Debug("bad4", "password", pw)
	// Safe keys must pass cleanly.
	slog.Info("ok", "user_id", "u_1", "ip_hash", "iph_0123456789abcdef", "status", 200)
}
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	// Test files must be skipped.
	testSrc := `package sample
import "log/slog"
func f() { slog.Info("test", "email", "a@b.c") }
`
	if err := os.WriteFile(filepath.Join(dir, "sample_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ScanDir(dir, Options{})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}

	want := map[string]bool{
		"username":   true,
		"remote_ip":  true,
		"email":      true,
		"user_agent": true,
		"password":   true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d violations %v, want %d", len(got), got, len(want))
	}
	for _, v := range got {
		if !want[v.Key] {
			t.Errorf("unexpected violation: %s", v)
		}
		delete(want, v.Key)
	}
	for missing := range want {
		t.Errorf("missed forbidden key %q", missing)
	}
}

func TestScanDirRespectsAllowKeysExtraForbiddenAndSkipDirs(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "ignored")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "skip.go"), []byte(`package ignored
import "log/slog"
func f() { slog.Info("x", "email", "a@b.c") }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main
import "log/slog"
func f() {
	slog.Info("x", "subject", "allowed-here", "folder_name", "Medical")
}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ScanDir(dir, Options{
		SkipDirs:       []string{"ignored"},
		AllowKeys:      []string{"subject"},
		ExtraForbidden: map[string]string{"folder_name": "user folder name"},
	})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(got) != 1 || got[0].Key != "folder_name" {
		t.Fatalf("got violations %v, want only folder_name", got)
	}
}

func TestKyPrimitivesSelfClean(t *testing.T) {
	AssertNoPIIFields(t, "../..", Options{})
}
