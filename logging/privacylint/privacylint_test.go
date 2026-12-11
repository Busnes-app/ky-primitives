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
	f1  = logging.DeclareString("session_token")
	f2  = logging.DeclareString("password_hash")
	f3  = logging.DeclareString("recovery_code")
	f4  = logging.DeclareString("capsule_key")
	f5  = logging.DeclareString("qname")
	f6  = logging.DeclareString("refresh_token")
	f7  = logging.DeclareString("client_secret")
	f8  = logging.DeclareString("userEmail")
	f9  = logging.DeclareString("sessionToken")
	f10 = logging.DeclareString("remoteIP")
	f11 = logging.DeclareString("APIKey")
	f12 = logging.DeclareString("PasswordHash")
	f13 = logging.DeclareString("QName")
	ok1 = logging.DeclareString("ip_hash")
	ok2 = logging.DeclareString("ipHash")
)

func emit() {
	slog.Info("ok",
		"user_id", "u_1",
		"userID", "u_1",
		"ip_hash", "iph_0123456789abcdef",
		"ipHash", "iph_0123456789abcdef",
		"reason_code", "timeout",
		"share_index", 1,
	)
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
		"userEmail":     true,
		"sessionToken":  true,
		"remoteIP":      true,
		"APIKey":        true,
		"PasswordHash":  true,
		"QName":         true,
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
	// Cross-file package constants, including an omitted/inherited const initializer.
	constSrc := `package sample

const (
	pkgSecretKey = "session_token"
	inheritedSecretKey
)

const prefixUser = "user_"
`
	mainSrc := `package sample

import (
	"context"
	mylog "log/slog"
	"time"

	kylog "github.com/Busnes-app/ky-primitives/logging"
)

var declaredBad = kylog.DeclareString("capsule_key")

// Tersely named *slog.Logger field (non-logger-like field name) must still be resolved by type.
type srv struct{ l *mylog.Logger }

func (s *srv) handle(ctx context.Context, dynamicKey, ip, email, ua, pw string) {
	const localKey = "recovery_code"

	// Standard level methods with literal, constant, inherited const, and concatenated keys.
	mylog.Info("a", "remote_ip", ip, "user_id", "u_1")
	s.l.Error("b", localKey, pw)
	s.l.Warn("c", prefixUser+"email", email)
	s.l.Info("inherited", inheritedSecretKey, "tok")

	// Dynamic string key followed by a forbidden literal key must still be scanned.
	s.l.Info("after-dynamic", dynamicKey, "safe-val", "api_key", "k")

	// Logger.With, Logger.WithGroup, Logger.Log, Logger.LogAttrs, slog.Group, slog.Attr literals.
	child := s.l.With(pkgSecretKey, "tok")
	child.WithGroup("cookie")
	child.Log(ctx, mylog.LevelWarn, "d", "user_agent", ua)
	child.LogAttrs(ctx, mylog.LevelError, "e",
		mylog.String("password_hash", pw),
		mylog.Attr{Key: "qname", Value: mylog.StringValue("secret.example")},
		mylog.Attr{"username", mylog.StringValue("alice")},
		mylog.Group("meta", "client_ip", ip),
	)

	// slog.Record.Add must also be scanned.
	rec := mylog.NewRecord(time.Now(), mylog.LevelInfo, "rec", 0)
	rec.Add("display_name", "Alice")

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
		"session_token": true, // both pkgSecretKey and inheritedSecretKey resolve to "session_token"
		"api_key":       true,
		"cookie":        true,
		"user_agent":    true,
		"password_hash": true,
		"qname":         true,
		"username":      true,
		"client_ip":     true,
		"display_name":  true,
	}
	seen := make(map[string]int)
	for _, v := range got {
		if !want[v.Key] {
			t.Errorf("unexpected violation: %s", v)
		}
		seen[v.Key]++
	}
	if seen["session_token"] != 2 {
		t.Errorf("session_token violations = %d, want 2 (explicit + inherited const)", seen["session_token"])
	}
	for k := range want {
		if seen[k] == 0 {
			t.Errorf("missed forbidden key %q", k)
		}
	}
}

func TestScanDirAvoidsFalsePositivesOnDynamicKeysShadowingAndRebinding(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import "log/slog"

const key = "email"

type unrelatedClient struct{}

func (unrelatedClient) With(k, v string) {}

func emitParam(key string) {
	slog.Info("event", key, "value")
}

func emitDynamic(dynamicKey string) {
	slog.Info("event", dynamicKey, "email", slog.String("status", "ok"), "user_id", "u_1")
	attr := slog.String("status", "ok")
	slog.Info("event", attr, "reason_code", "email")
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
		slog.Info("event", safeKey, "ok")
	}
	select {
	case key := <-ch:
		slog.Info("event", key, "ok")
	default:
		const safeKey = "password"
		_ = safeKey
	}
	slog.Info("event", safeKey, "ok")
}

func emitReboundNonLogger() {
	sink := slog.Default()
	_ = sink
	{
		// Inner block rebinds sink to an unrelated non-logger type; must not be flagged.
		sink := unrelatedClient{}
		sink.With("email", "a@b.c")
	}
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
	slog.Info("x", "subject", "allowed-here", "folderName", "Medical")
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
	if len(got) != 1 || got[0].Key != "folderName" {
		t.Fatalf("got violations %v, want only folderName", got)
	}
}

func TestKyPrimitivesSelfClean(t *testing.T) {
	AssertNoPIIFields(t, "../..", Options{})
}
