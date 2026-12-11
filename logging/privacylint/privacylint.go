// Package privacylint provides a reusable Go AST + go/types test helper that guards
// against logging PII, raw IP addresses, or credentials as structured log field names.
//
// Products import this package in a single *_test.go file and call
// privacylint.AssertNoPIIFields(t, ".", privacylint.Options{}) so CI blocks regressions
// before code is merged.
package privacylint

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const (
	slogImportPath    = "log/slog"
	loggingImportPath = "github.com/Busnes-app/ky-primitives/logging"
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

	// ExtraForbidden adds product-specific forbidden field names mapped to the reason
	// they are forbidden.
	ExtraForbidden map[string]string

	// AllowKeys exempts specific keys from forbidden checks when a product has a
	// documented, non-PII meaning for that key name.
	AllowKeys []string
}

// DefaultForbiddenKeys returns a fresh copy of the suite-wide forbidden log field names
// covering raw IP addresses, User-Agents, DNS query names, PII, correspondence metadata,
// and credentials.
func DefaultForbiddenKeys() map[string]string {
	return map[string]string{
		"ip":             "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"remote_ip":      "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"client_ip":      "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"ip_address":     "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"source_address": "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
		"user_agent":     "User-Agent strings are client fingerprinting PII",
		"qname":          "DNS query names are browsing-history PII",
		"email":          "email addresses are PII; log opaque user_id instead",
		"user_email":     "email addresses are PII; log opaque user_id instead",
		"username":       "usernames are PII; log opaque user_id instead",
		"user_name":      "usernames are PII; log opaque user_id instead",
		"actor_username": "usernames are PII; log opaque actor_id instead",
		"display_name":   "display names are PII; log opaque user_id instead",
		"sender":         "sender addresses are correspondence PII",
		"recipient":      "recipient addresses are correspondence PII",
		"subject":        "subject lines are user content",
		"body":           "message bodies are user content",
		"snippet":        "message snippets are user content",
		"password":       "credentials must never be logged",
		"passwd":         "credentials must never be logged",
		"password_hash":  "password hashes must never be logged",
		"secret":         "secrets must never be logged",
		"token":          "tokens must never be logged",
		"session_token":  "session tokens must never be logged",
		"recovery_code":  "recovery codes must never be logged",
		"capsule_key":    "capsule keys must never be logged",
		"share_value":    "custodian share values must never be logged",
		"share":          "custodian share values must never be logged",
		"api_key":        "API keys must never be logged",
		"private_key":    "private keys must never be logged",
		"device_secret":  "device secrets must never be logged",
		"csrf_token":     "CSRF tokens must never be logged",
		"authorization":  "Authorization headers carry credentials",
		"cookie":         "cookies carry session credentials",
	}
}

var forbiddenSingleTokens = map[string]string{
	"password":      "credentials must never be logged",
	"passwd":        "credentials must never be logged",
	"secret":        "secrets must never be logged",
	"token":         "tokens must never be logged",
	"credential":    "credentials must never be logged",
	"credentials":   "credentials must never be logged",
	"authorization": "Authorization headers carry credentials",
	"cookie":        "cookies carry session credentials",
	"cookies":       "cookies carry session credentials",
	"email":         "email addresses are PII; log opaque user_id instead",
	"username":      "usernames are PII; log opaque user_id instead",
	"qname":         "DNS query names are browsing-history PII",
	"sender":        "sender addresses are correspondence PII",
	"recipient":     "recipient addresses are correspondence PII",
	"subject":       "subject lines are user content",
	"snippet":       "message snippets are user content",
}

var forbiddenSubstrings = []struct {
	sub    string
	reason string
}{
	{"private_key", "private keys must never be logged"},
	{"api_key", "API keys must never be logged"},
	{"capsule_key", "capsule keys must never be logged"},
	{"recovery_code", "recovery codes must never be logged"},
	{"share_value", "custodian share values must never be logged"},
	{"user_agent", "User-Agent strings are client fingerprinting PII"},
	{"user_name", "usernames are PII; log opaque user_id instead"},
	{"q_name", "DNS query names are browsing-history PII"},
	{"remote_ip", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"client_ip", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"ip_address", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"source_address", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"display_name", "display names are PII; log opaque user_id instead"},
}

// slogKVFuncs maps log/slog package functions and *slog.Logger methods to the argument
// index where alternating key/value pairs (or slog.Attr values) start.
var slogKVFuncs = map[string]int{
	"Debug":        1,
	"Info":         1,
	"Warn":         1,
	"Error":        1,
	"DebugContext": 2,
	"InfoContext":  2,
	"WarnContext":  2,
	"ErrorContext": 2,
	"Log":          3,
	"With":         0,
}

// wrapperKVFuncs maps common product wrapper logger methods (for non-slog custom logger
// wrappers) to their KV start index.
var wrapperKVFuncs = map[string]int{
	"Debug":        1,
	"Info":         1,
	"Warn":         1,
	"Error":        1,
	"DebugContext": 2,
	"InfoContext":  2,
	"WarnContext":  2,
	"ErrorContext": 2,
}

// slogAttrConstructors are log/slog functions whose first argument is an attribute key.
var slogAttrConstructors = map[string]bool{
	"String":     true,
	"Int":        true,
	"Int64":      true,
	"Uint64":     true,
	"Float64":    true,
	"Bool":       true,
	"Time":       true,
	"Duration":   true,
	"Any":        true,
	"Group":      true,
	"GroupAttrs": true,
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

type ruleSet struct {
	exact map[string]string
	allow map[string]bool
}

func newRuleSet(opts Options) ruleSet {
	exact := DefaultForbiddenKeys()
	for k, why := range opts.ExtraForbidden {
		exact[normalizeKey(k)] = why
		exact[strings.ToLower(strings.TrimSpace(k))] = why
	}
	allow := make(map[string]bool, len(opts.AllowKeys)*2)
	for _, a := range opts.AllowKeys {
		raw := strings.ToLower(strings.TrimSpace(a))
		norm := normalizeKey(a)
		allow[raw] = true
		allow[norm] = true
		delete(exact, raw)
		delete(exact, norm)
	}
	return ruleSet{exact: maps.Clone(exact), allow: allow}
}

// normalizeKey splits camelCase and PascalCase word boundaries with underscores before
// lowercasing so compound keys like "userEmail", "sessionToken", "remoteIP", and "APIKey"
// normalize to "user_email", "session_token", "remote_ip", and "api_key".
func normalizeKey(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	for i, r := range runes {
		if r == '-' || r == '.' || r == ' ' {
			b.WriteByte('_')
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func (r ruleSet) check(key string) (string, bool) {
	raw := strings.ToLower(strings.TrimSpace(key))
	norm := normalizeKey(key)
	if norm == "" || r.allow[raw] || r.allow[norm] {
		return "", false
	}
	if why, bad := r.exact[raw]; bad {
		return why, true
	}
	if why, bad := r.exact[norm]; bad {
		return why, true
	}
	for _, sub := range forbiddenSubstrings {
		if strings.Contains(norm, sub.sub) {
			return sub.reason, true
		}
	}
	for _, tok := range strings.FieldsFunc(norm, func(c rune) bool { return c == '_' }) {
		if why, bad := forbiddenSingleTokens[tok]; bad {
			return why, true
		}
	}
	return "", false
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

// ScanDir walks non-test Go files under root, type-checks each package with go/types,
// and returns every forbidden log field usage.
func ScanDir(root string, opts Options) ([]Violation, error) {
	rules := newRuleSet(opts)
	skipSet := make(map[string]bool, len(opts.SkipDirs))
	for _, d := range opts.SkipDirs {
		skipSet[filepath.ToSlash(filepath.Clean(d))] = true
	}

	type pkgKey struct {
		dir string
		pkg string
	}

	fset := token.NewFileSet()
	byPkg := make(map[pkgKey][]*ast.File)
	var pkgOrder []pkgKey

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
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		k := pkgKey{dir: filepath.Dir(path), pkg: file.Name.Name}
		if _, seen := byPkg[k]; !seen {
			pkgOrder = append(pkgOrder, k)
		}
		byPkg[k] = append(byPkg[k], file)
		return nil
	})
	if err != nil {
		return nil, err
	}

	stdImporter := importer.Default()
	var violations []Violation
	for _, k := range pkgOrder {
		files := byPkg[k]
		info := &types.Info{
			Types:      make(map[ast.Expr]types.TypeAndValue),
			Defs:       make(map[*ast.Ident]types.Object),
			Uses:       make(map[*ast.Ident]types.Object),
			Selections: make(map[*ast.SelectorExpr]*types.Selection),
		}
		conf := types.Config{
			Importer:                 stdImporter,
			Error:                    func(error) {}, // partial type info still resolves stdlib log/slog and local consts
			DisableUnusedImportCheck: true,
		}
		_, _ = conf.Check(k.pkg, fset, files, info)
		for _, file := range files {
			violations = append(violations, scanFile(fset, file, info, rules)...)
		}
	}
	return violations, nil
}

type fileImports struct {
	slogAliases    map[string]bool
	loggingAliases map[string]bool
}

func parseImports(file *ast.File) fileImports {
	fi := fileImports{
		slogAliases:    make(map[string]bool),
		loggingAliases: make(map[string]bool),
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
			if alias == "_" || alias == "." {
				continue
			}
		}
		switch path {
		case slogImportPath:
			if alias == "" {
				alias = "slog"
			}
			fi.slogAliases[alias] = true
		case loggingImportPath:
			if alias == "" {
				alias = "logging"
			}
			fi.loggingAliases[alias] = true
		}
	}
	return fi
}

func scanFile(fset *token.FileSet, file *ast.File, info *types.Info, rules ruleSet) []Violation {
	imports := parseImports(file)
	var out []Violation

	checkKey := func(expr ast.Expr) {
		key, ok := evalTypedString(expr, info)
		if !ok {
			return
		}
		if why, bad := rules.check(key); bad {
			out = append(out, Violation{
				Position: fset.Position(expr.Pos()),
				Key:      key,
				Reason:   why,
			})
		}
	}

	scanKVArgs := func(args []ast.Expr, start int) {
		for i := start; i < len(args); {
			arg := args[i]
			if isSlogAttrArg(arg, info, imports.slogAliases) {
				i++
				continue
			}
			if isStringArg(arg, info) {
				checkKey(arg)
				i += 2
				continue
			}
			// Neither a slog.Attr nor a statically known string (e.g. an untyped `any`
			// variable whose runtime value could be either a 1-slot Attr or a 2-slot key).
			// Stop positional KV scanning here to avoid misaligning subsequent arguments;
			// nested slog.Attr literals/constructors are still inspected by ast.Inspect.
			break
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isSlogAttrType(info.TypeOf(node)) || isSlogAttrCompositeAST(node, imports.slogAliases) {
				for idx, elt := range node.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Key" {
							checkKey(kv.Value)
						}
					} else if idx == 0 {
						checkKey(elt)
					}
				}
			}

		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := sel.Sel.Name

			// 1. ky-primitives/logging.Declare*(key)
			if declareConstructors[name] && len(node.Args) >= 1 && isLoggingCall(sel, info, imports.loggingAliases) {
				checkKey(node.Args[0])
				return true
			}

			// 2. log/slog package functions (including aliased imports)
			if isSlogPkgCall(sel, info, imports.slogAliases) {
				if slogAttrConstructors[name] && len(node.Args) >= 1 {
					checkKey(node.Args[0])
					if name == "Group" {
						scanKVArgs(node.Args, 1)
					}
					return true
				}
				if start, ok := slogKVFuncs[name]; ok && len(node.Args) > start {
					scanKVArgs(node.Args, start)
					return true
				}
				return true
			}

			// 3. *log/slog.Logger / log/slog.Logger methods (resolved by type regardless of receiver name)
			if recvType := receiverType(sel, info); recvType != nil {
				if isNamedType(recvType, slogImportPath, "Logger") {
					if name == "WithGroup" && len(node.Args) >= 1 {
						checkKey(node.Args[0])
						return true
					}
					if start, ok := slogKVFuncs[name]; ok && len(node.Args) > start {
						scanKVArgs(node.Args, start)
						return true
					}
					return true
				}

				// 4. *log/slog.Record / log/slog.Record methods (Record.Add)
				if isNamedType(recvType, slogImportPath, "Record") {
					if name == "Add" && len(node.Args) > 0 {
						scanKVArgs(node.Args, 0)
					}
					return true
				}

				// 5. Custom product logger wrapper types (e.g., *internal/logging.Logger)
				if isCustomLoggerWrapper(recvType) {
					if start, ok := wrapperKVFuncs[name]; ok && len(node.Args) > start {
						scanKVArgs(node.Args, start)
					}
					return true
				}
			}
		}
		return true
	})

	return out
}

func evalTypedString(expr ast.Expr, info *types.Info) (string, bool) {
	if tv, ok := info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return constant.StringVal(tv.Value), true
	}
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		v, err := strconv.Unquote(lit.Value)
		if err == nil {
			return v, true
		}
	}
	return "", false
}

func isStringArg(expr ast.Expr, info *types.Info) bool {
	if tv, ok := info.Types[expr]; ok {
		if tv.Value != nil && tv.Value.Kind() == constant.String {
			return true
		}
		if tv.Type != nil {
			if basic, ok := tv.Type.Underlying().(*types.Basic); ok && (basic.Info()&types.IsString != 0) {
				return true
			}
		}
	}
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return true
	}
	return false
}

func isSlogAttrArg(expr ast.Expr, info *types.Info, slogAliases map[string]bool) bool {
	if t := info.TypeOf(expr); isSlogAttrType(t) {
		return true
	}
	switch e := expr.(type) {
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			return slogAttrConstructors[sel.Sel.Name] && isSlogPkgCall(sel, info, slogAliases)
		}
	case *ast.CompositeLit:
		return isSlogAttrCompositeAST(e, slogAliases)
	}
	return false
}

func isSlogAttrCompositeAST(lit *ast.CompositeLit, slogAliases map[string]bool) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Attr" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && slogAliases[id.Name]
}

func isSlogAttrType(t types.Type) bool {
	return isNamedType(t, slogImportPath, "Attr")
}

func isNamedType(t types.Type, pkgPath, typeName string) bool {
	if t == nil {
		return false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == pkgPath && obj.Name() == typeName
}

func receiverType(sel *ast.SelectorExpr, info *types.Info) types.Type {
	if s, ok := info.Selections[sel]; ok && s != nil {
		return s.Recv()
	}
	return info.TypeOf(sel.X)
}

func isSlogPkgCall(sel *ast.SelectorExpr, info *types.Info, slogAliases map[string]bool) bool {
	if id, ok := sel.X.(*ast.Ident); ok {
		if pkgName, ok := info.Uses[id].(*types.PkgName); ok {
			return pkgName.Imported().Path() == slogImportPath
		}
		return slogAliases[id.Name]
	}
	return false
}

func isLoggingCall(sel *ast.SelectorExpr, info *types.Info, loggingAliases map[string]bool) bool {
	if id, ok := sel.X.(*ast.Ident); ok {
		if pkgName, ok := info.Uses[id].(*types.PkgName); ok {
			return pkgName.Imported().Path() == loggingImportPath
		}
		return loggingAliases[id.Name]
	}
	return false
}

func isCustomLoggerWrapper(t types.Type) bool {
	if t == nil {
		return false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	if obj == nil {
		return false
	}
	// Do not confuse an unrelated client type with a logger wrapper.
	return strings.Contains(strings.ToLower(obj.Name()), "logger")
}
