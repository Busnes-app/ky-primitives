// Package privacylint provides a reusable Go AST test helper that guards against
// logging PII, raw IP addresses, or credentials as structured log field names.
//
// Products import this package in a single *_test.go file and call
// privacylint.AssertNoPIIFields(t, ".", privacylint.Options{}) so CI blocks regressions
// before code is merged.
package privacylint

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Violation describes one forbidden structured-log key found in Go source.
type Violation struct {
	Position token.Position
	Key      string
	Reason   string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s: forbidden log field %q (%s)", v.Position, v.Key, v.Reason)
}

// Options configures ScanDir and AssertNoPIIFields.
type Options struct {
	// SkipDirs lists directory base names or relative paths (forward-slash separated)
	// to skip in addition to hidden directories, "vendor", and "testdata".
	SkipDirs []string

	// ExtraForbidden adds product-specific forbidden field names (lowercased) mapped to
	// the reason they are forbidden.
	ExtraForbidden map[string]string

	// AllowKeys exempts specific keys from DefaultForbiddenKeys when a product has a
	// documented, non-PII meaning for that key name.
	AllowKeys []string
}

// DefaultForbiddenKeys returns a fresh copy of the suite-wide forbidden log field names
// covering raw IP addresses, User-Agents, PII, correspondence metadata, and credentials.
func DefaultForbiddenKeys() map[string]string {
	return map[string]string{
		"ip":             "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"remote_ip":      "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"client_ip":      "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"ip_address":     "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"source_address": "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"user_agent":     "User-Agent strings are client fingerprinting PII",
		"email":          "email addresses are PII; log opaque user_id instead",
		"user_email":     "email addresses are PII; log opaque user_id instead",
		"username":       "usernames are PII; log opaque user_id instead",
		"actor_username": "usernames are PII; log opaque actor_id instead",
		"display_name":   "display names are PII; log opaque user_id instead",
		"sender":         "sender addresses are correspondence PII",
		"recipient":      "recipient addresses are correspondence PII",
		"subject":        "subject lines are user content",
		"body":           "message bodies are user content",
		"snippet":        "message snippets are user content",
		"password":       "credentials must never be logged",
		"passwd":         "credentials must never be logged",
		"secret":         "secrets must never be logged",
		"token":          "tokens must never be logged",
		"api_key":        "API keys must never be logged",
		"private_key":    "private keys must never be logged",
		"device_secret":  "device secrets must never be logged",
		"csrf_token":     "CSRF tokens must never be logged",
		"authorization":  "Authorization headers carry credentials",
		"cookie":         "cookies carry session credentials",
	}
}

// structuredLogFuncs maps structured logging method/function names to the argument index
// where alternating key/value pairs (or slog.Attr values) start.
var structuredLogFuncs = map[string]int{
	"Debug":        1,
	"Info":         1,
	"Warn":         1,
	"Error":        1,
	"DebugContext": 2,
	"InfoContext":  2,
	"WarnContext":  2,
	"ErrorContext": 2,
}

// attrConstructors are slog.Attr constructors whose first argument is the attribute key.
var attrConstructors = map[string]bool{
	"String":   true,
	"Int":      true,
	"Int64":    true,
	"Uint64":   true,
	"Float64":  true,
	"Bool":     true,
	"Time":     true,
	"Duration": true,
	"Any":      true,
	"Group":    true,
}

// declareConstructors are ky-primitives/logging field declaration functions whose first
// argument is the declared field key.
var declareConstructors = map[string]bool{
	"DeclareString":   true,
	"DeclareInt":      true,
	"DeclareBool":     true,
	"DeclareTime":     true,
	"DeclareDuration": true,
}

// AssertNoPIIFields scans every non-test Go file under root and fails t for any
// forbidden structured-log key or logging.Declare* registration.
func AssertNoPIIFields(t testing.TB, root string, opts Options) {
	t.Helper()
	violations, err := ScanDir(root, opts)
	if err != nil {
		t.Fatalf("privacylint.ScanDir(%q): %v", root, err)
	}
	for _, v := range violations {
		t.Error(v.String())
	}
}

// ScanDir walks non-test Go files under root and returns every forbidden log field usage.
func ScanDir(root string, opts Options) ([]Violation, error) {
	forbidden := buildForbidden(opts)
	skipSet := make(map[string]bool, len(opts.SkipDirs))
	for _, d := range opts.SkipDirs {
		skipSet[filepath.ToSlash(filepath.Clean(d))] = true
	}

	fset := token.NewFileSet()
	var violations []Violation

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			name := d.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") {
				return fs.SkipDir
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr == nil && (skipSet[name] || skipSet[filepath.ToSlash(rel)]) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		violations = append(violations, scanFile(fset, file, forbidden)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return violations, nil
}

func buildForbidden(opts Options) map[string]string {
	m := DefaultForbiddenKeys()
	for k, why := range opts.ExtraForbidden {
		m[strings.ToLower(k)] = why
	}
	for _, allow := range opts.AllowKeys {
		delete(m, strings.ToLower(allow))
	}
	return maps.Clone(m)
}

func scanFile(fset *token.FileSet, file *ast.File, forbidden map[string]string) []Violation {
	var out []Violation

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := sel.Sel.Name

		// 1. logging.Declare*(forbiddenKey)
		if declareConstructors[name] && len(call.Args) >= 1 {
			if key, ok := stringLit(call.Args[0]); ok {
				if why, bad := forbidden[strings.ToLower(key)]; bad {
					out = append(out, Violation{
						Position: fset.Position(call.Args[0].Pos()),
						Key:      key,
						Reason:   why,
					})
				}
			}
			return true
		}

		// 2. slog.String(forbiddenKey, ...) / slog.Any(...) etc.
		if attrConstructors[name] && len(call.Args) >= 2 && isSlogSelector(sel.X) {
			if key, ok := stringLit(call.Args[0]); ok {
				if why, bad := forbidden[strings.ToLower(key)]; bad {
					out = append(out, Violation{
						Position: fset.Position(call.Args[0].Pos()),
						Key:      key,
						Reason:   why,
					})
				}
			}
			return true
		}

		// 3. Structured logger calls: lg.Info("msg", "key", val, ...), slog.WarnContext(ctx, "msg", "key", val, ...)
		startIdx, isLog := structuredLogFuncs[name]
		if !isLog || len(call.Args) <= startIdx || !looksLikeLogger(sel.X) {
			return true
		}
		for i := startIdx; i < len(call.Args); {
			key, ok := stringLit(call.Args[i])
			if !ok {
				// Could be a slog.Attr or helper expression; inspect next arg individually.
				i++
				continue
			}
			if why, bad := forbidden[strings.ToLower(key)]; bad {
				out = append(out, Violation{
					Position: fset.Position(call.Args[i].Pos()),
					Key:      key,
					Reason:   why,
				})
			}
			// Skip paired value for string-key/value arguments.
			i += 2
		}
		return true
	})

	return out
}

func stringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func isSlogSelector(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "slog"
}

// looksLikeLogger filters out unrelated methods named Info/Error/Warn/Debug on non-logger
// receivers while catching slog, logger, log, lg, and selector/call chains ending in them.
func looksLikeLogger(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return isLoggerName(x.Name)
	case *ast.SelectorExpr:
		return isLoggerName(x.Sel.Name)
	case *ast.CallExpr:
		// e.g. slog.Default().Warn(...) or logger.With(...).Info(...)
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Default" || sel.Sel.Name == "With" || sel.Sel.Name == "WithGroup" || sel.Sel.Name == "Logger" {
				return looksLikeLogger(sel.X) || isSlogSelector(sel.X) || isLoggerName(sel.Sel.Name)
			}
		}
	}
	return false
}

func isLoggerName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "slog" || lower == "log" || lower == "lg" || strings.Contains(lower, "log")
}
