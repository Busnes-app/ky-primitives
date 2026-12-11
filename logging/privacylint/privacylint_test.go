package privacylint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDirCatchesPolicyForbiddenKeys(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import (
	"log/slog"

	"github.com/Busnes-app/ky-primitives/logging"
)

var (
	f1 = logging.DeclareString("session_token")
	f2 = logging.DeclareString("password_hash")
	f3 = logging.DeclareString("recovery_code")
	f4 = logging.DeclareString("capsule_key")
	f5 = logging.DeclareString("qname")
	f6 = logging.DeclareString("refresh_token")
	f7 = logging.DeclareString("client_secret")
	ok = logging.DeclareString("ip_hash")
)

func emit() {
	slog.Info("ok", "user_id", "u_1", "ip_hash", "iph_0123456789abcdef", "reason_code", "timeout", "share_index", 1)
}
`
	if err := os.WriteFile(filepath.Join(dir, "policy.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ScanDir(dir, Options{})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}

	want := map[string]bool{
		"session_token": true,
		"password_hash": true,
		"recovery_code": true,
		"capsule_key":   true,
		"qname":         true,
		"refresh_token": true,
		"client_secret": true,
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
		t.Errorf("missed policy-forbidden key %q", missing)
	}
}

func TestScanDirCatchesAllSlogForms(t *testing.T) {
	dir := t.TempDir()
	// Cross-file package constant.
	constSrc := `package sample

const pkgSecretKey = "session_token"
const prefixUser = "user_"
`
	mainSrc := `package sample

import (
	"context"
	mylog "log/slog"

	kylog "github.com/Busnes-app/ky-primitives/logging"
)

var declaredBad = kylog.DeclareString("capsule_key")

type srv struct{ logger *mylog.Logger }

func (s *srv) handle(ctx context.Context, ip, email, ua, pw string) {
	const localKey = "recovery_code"

	// Standard level methods with literal, constant, and concatenated keys.
	mylog.Info("a", "remote_ip", ip, "user_id", "u_1")
	s.logger.Error("b", localKey, pw)
	s.logger.Warn("c", prefixUser+"email", email)

	// Logger.With, Logger.Log, Logger.LogAttrs, slog.Group nested keys, and slog.Attr literals.
	child := s.logger.With(pkgSecretKey, "tok")
	child.Log(ctx, mylog.LevelWarn, "d", "user_agent", ua)
	child.LogAttrs(ctx, mylog.LevelError, "e",
		mylog.String("password_hash", pw),
		mylog.Attr{Key: "qname", Value: mylog.StringValue("secret.example")},
		mylog.Attr{"username", mylog.StringValue("alice")},
		mylog.Group("meta", "client_ip", ip),
	)

	// Safe keys must pass cleanly.
	mylog.Info("ok", "user_id", "u_1", "ip_hash", "iph_0123456789abcdef", "status", 200)
	child.LogAttrs(ctx, mylog.LevelInfo, "ok2",
		mylog.Attr{Key: "actor_id", Value: mylog.StringValue("u_1")},
	)
}
`
	if err := os.WriteFile(filepath.Join(dir, "consts.go"), []byte(constSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(mainSrc), 0o600); err != nil {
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
		"capsule_key":   true,
		"remote_ip":     true,
		"recovery_code": true,
		"user_email":    true,
		"session_token": true,
		"user_agent":    true,
		"password_hash": true,
		"qname":         true,
		"username":      true,
		"client_ip":     true,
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

func TestScanDirAvoidsFalsePositivesOnDynamicKeysAndShadowing(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import "log/slog"

const key = "email"

func emitParam(key string) {
	// Parameter shadows package const "email"; must not be flagged.
	slog.Info("event", key, "value")
}

func emitDynamic(dynamicKey string) {
	// Dynamic key paired with a string value "email" must not misalign and flag the value.
	slog.Info("event", dynamicKey, "email", slog.String("status", "ok"), "user_id", "u_1")
	// A slog.Attr variable occupies one slot; subsequent safe KV pairs with value "email" must not misalign.
	attr := slog.String("status", "ok")
	slog.Info("event", attr, "reason_code", "email")
}

func emitUnresolvedConstShadow() {
	// A shadowing const whose value cannot be resolved statically must still clear outer const key = "email".
	const key = unknownExternalConst
	slog.Info("event", key, "ok")
}

func emitLocalShadow() {
	key := "status"
	slog.Info("event", key, "email")
}

func emitVarShadow() {
	var key = "status"
	slog.Info("event", key, "password")
}

func emitInitScopes(enabled bool, x any) {
	if key := "status"; enabled {
		slog.Info("event", key, "ok")
	} else {
		slog.Info("event", key, "fallback")
	}
	for key := "status"; enabled; enabled = false {
		slog.Info("event", key, "loop")
	}
	switch key := "status"; key {
	case "status":
		slog.Info("event", key, "switch")
	}
	switch key := x.(type) {
	case string:
		slog.Info("event", key, "typeswitch")
	}
}

func emitCaseAndCommScopes(n int, ch <-chan string) {
	const safeKey = "status"
	switch n {
	case 1:
		const safeKey = "email"
		_ = safeKey
	case 2:
		// Must not inherit case 1's const safeKey = "email".
		slog.Info("event", safeKey, "ok")
	}
	select {
	case key := <-ch:
		// CommClause short decl shadows package const key = "email".
		slog.Info("event", key, "ok")
	default:
		const safeKey = "password"
		_ = safeKey
	}
	slog.Info("event", safeKey, "ok")
}
`
	if err := os.WriteFile(filepath.Join(dir, "shadow.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ScanDir(dir, Options{})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got false-positive violations %v, want 0", got)
	}
}

func TestKyPrimitivesSelfClean(t *testing.T) {
	AssertNoPIIFields(t, "../..", Options{})
}
