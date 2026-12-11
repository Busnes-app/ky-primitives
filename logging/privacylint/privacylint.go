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

	// ExtraForbidden adds product-specific forbidden field names (lowercased) mapped to
	// the reason they are forbidden.
	ExtraForbidden map[string]string

	// AllowKeys exempts specific exact keys from forbidden checks when a product has a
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

// forbiddenTokens matches underscore-delimited tokens or multi-token suffixes/phrases
// inside compound field names (such as "refresh_token", "client_secret", "backup_password_hash").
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
	{"remote_ip", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"client_ip", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"ip_address", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"source_address", "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash"},
	{"display_name", "display names are PII; log opaque user_id instead"},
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
	"Log":          3,
	"With":         0,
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

type ruleSet struct {
	exact map[string]string
	allow map[string]bool
}

func newRuleSet(opts Options) ruleSet {
	exact := DefaultForbiddenKeys()
	for k, why := range opts.ExtraForbidden {
		exact[strings.ToLower(k)] = why
	}
	allow := make(map[string]bool, len(opts.AllowKeys))
	for _, a := range opts.AllowKeys {
		norm := strings.ToLower(a)
		allow[norm] = true
		delete(exact, norm)
	}
	return ruleSet{exact: maps.Clone(exact), allow: allow}
}

func (r ruleSet) check(key string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" || r.allow[norm] {
		return "", false
	}
	if why, bad := r.exact[norm]; bad {
		return why, true
	}
	for _, sub := range forbiddenSubstrings {
		if strings.Contains(norm, sub.sub) {
			return sub.reason, true
		}
	}
	for _, tok := range splitTokens(norm) {
		if why, bad := forbiddenSingleTokens[tok]; bad {
			return why, true
		}
	}
	return "", false
}

func splitTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	})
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
	rules := newRuleSet(opts)
	skipSet := make(map[string]bool, len(opts.SkipDirs))
	for _, d := range opts.SkipDirs {
		skipSet[filepath.ToSlash(filepath.Clean(d))] = true
	}

	// Group parsed files by directory so package-level string constants declared in one
	// file resolve when referenced in another file of the same package.
	fset := token.NewFileSet()
	byDir := make(map[string][]*ast.File)
	var dirOrder []string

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
		dir := filepath.Dir(path)
		if _, seen := byDir[dir]; !seen {
			dirOrder = append(dirOrder, dir)
		}
		byDir[dir] = append(byDir[dir], file)
		return nil
	})
	if err != nil {
		return nil, err
	}

	var violations []Violation
	for _, dir := range dirOrder {
		files := byDir[dir]
		pkgConsts := collectPackageConsts(files)
		for _, file := range files {
			violations = append(violations, scanFile(fset, file, pkgConsts, rules)...)
		}
	}
	return violations, nil
}

func collectPackageConsts(files []*ast.File) map[string]string {
	consts := make(map[string]string)
	// Two passes resolve simple cross-file constant chains (const a = "x"; const b = a + "_y").
	for range 2 {
		for _, file := range files {
			for _, decl := range file.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				collectConstSpecs(gd, consts)
			}
		}
	}
	return consts
}

func collectConstSpecs(gd *ast.GenDecl, consts map[string]string) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if name.Name == "_" {
				continue
			}
			if i < len(vs.Values) {
				if val, ok := evalStringExpr(vs.Values[i], consts); ok {
					consts[name.Name] = val
					continue
				}
			}
			// A shadowing const whose value cannot be evaluated must still shadow any outer const.
			delete(consts, name.Name)
		}
	}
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

func scanFile(fset *token.FileSet, file *ast.File, pkgConsts map[string]string, rules ruleSet) []Violation {
	imports := parseImports(file)
	var out []Violation

	checkKey := func(expr ast.Expr, consts map[string]string) {
		key, ok := evalStringExpr(expr, consts)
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

	scanKVArgs := func(args []ast.Expr, start int, consts map[string]string) {
		for i := start; i < len(args); {
			if isSlogAttrExpr(args[i], imports.slogAliases) {
				// Standalone slog.Attr argument occupies one slot; its own key is checked
				// by the CompositeLit / CallExpr visitor.
				i++
				continue
			}
			if _, ok := evalStringExpr(args[i], consts); ok {
				checkKey(args[i], consts)
				i += 2
				continue
			}
			// An unresolved identifier or call could be either a standalone slog.Attr
			// (1 slot) or a dynamic string key (2 slots). Stop positional KV scanning
			// here so remaining values cannot be misaligned as keys; nested slog.Attr
			// constructors/literals are still checked by the AST walk.
			break
		}
	}

	var walk func(n ast.Node, consts map[string]string, loggers map[string]bool)
	walk = func(n ast.Node, consts map[string]string, loggers map[string]bool) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			shadowFieldList(node.Recv, localConsts)
			shadowFuncType(node.Type, localConsts)
			collectParamLoggers(node.Type, imports.slogAliases, localLoggers)
			if node.Body != nil {
				walk(node.Body, localConsts, localLoggers)
			}
			return

		case *ast.FuncLit:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			shadowFuncType(node.Type, localConsts)
			collectParamLoggers(node.Type, imports.slogAliases, localLoggers)
			if node.Body != nil {
				walk(node.Body, localConsts, localLoggers)
			}
			return

		case *ast.IfStmt:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			if node.Init != nil {
				applyStmtBindings(node.Init, localConsts, localLoggers, imports.slogAliases)
				walk(node.Init, localConsts, localLoggers)
			}
			walk(node.Cond, localConsts, localLoggers)
			walk(node.Body, localConsts, localLoggers)
			if node.Else != nil {
				walk(node.Else, localConsts, localLoggers)
			}
			return

		case *ast.ForStmt:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			if node.Init != nil {
				applyStmtBindings(node.Init, localConsts, localLoggers, imports.slogAliases)
				walk(node.Init, localConsts, localLoggers)
			}
			walk(node.Cond, localConsts, localLoggers)
			walk(node.Post, localConsts, localLoggers)
			walk(node.Body, localConsts, localLoggers)
			return

		case *ast.SwitchStmt:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			if node.Init != nil {
				applyStmtBindings(node.Init, localConsts, localLoggers, imports.slogAliases)
				walk(node.Init, localConsts, localLoggers)
			}
			walk(node.Tag, localConsts, localLoggers)
			walk(node.Body, localConsts, localLoggers)
			return

		case *ast.TypeSwitchStmt:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			if node.Init != nil {
				applyStmtBindings(node.Init, localConsts, localLoggers, imports.slogAliases)
				walk(node.Init, localConsts, localLoggers)
			}
			if node.Assign != nil {
				applyStmtBindings(node.Assign, localConsts, localLoggers, imports.slogAliases)
				walk(node.Assign, localConsts, localLoggers)
			}
			walk(node.Body, localConsts, localLoggers)
			return

		case *ast.RangeStmt:
			localConsts := maps.Clone(consts)
			if node.Tok == token.DEFINE {
				shadowExpr(node.Key, localConsts)
				shadowExpr(node.Value, localConsts)
			}
			walk(node.X, consts, loggers)
			walk(node.Body, localConsts, loggers)
			return

		case *ast.CaseClause:
			for _, expr := range node.List {
				walk(expr, consts, loggers)
			}
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			for _, stmt := range node.Body {
				applyStmtBindings(stmt, localConsts, localLoggers, imports.slogAliases)
				walk(stmt, localConsts, localLoggers)
			}
			return

		case *ast.CommClause:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			if node.Comm != nil {
				applyStmtBindings(node.Comm, localConsts, localLoggers, imports.slogAliases)
				walk(node.Comm, localConsts, localLoggers)
			}
			for _, stmt := range node.Body {
				applyStmtBindings(stmt, localConsts, localLoggers, imports.slogAliases)
				walk(stmt, localConsts, localLoggers)
			}
			return

		case *ast.BlockStmt:
			localConsts := maps.Clone(consts)
			localLoggers := maps.Clone(loggers)
			for _, stmt := range node.List {
				applyStmtBindings(stmt, localConsts, localLoggers, imports.slogAliases)
				walk(stmt, localConsts, localLoggers)
			}
			return

		case *ast.CompositeLit:
			// Catch slog.Attr{Key: "email", ...} and positional slog.Attr{"email", ...}
			if sel, ok := node.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Attr" && isAlias(sel.X, imports.slogAliases) {
				if len(node.Elts) > 0 {
					for idx, elt := range node.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Key" {
								checkKey(kv.Value, consts)
							}
						} else if idx == 0 {
							checkKey(elt, consts)
						}
					}
				}
			}

		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				name := sel.Sel.Name

				// 1. logging.Declare*(key)
				if declareConstructors[name] && len(node.Args) >= 1 && (isAlias(sel.X, imports.loggingAliases) || isLoggingName(sel.X)) {
					checkKey(node.Args[0], consts)
				}

				// 2. slog.String/Int/Any/Group/...(key, ...)
				if attrConstructors[name] && len(node.Args) >= 2 && isAlias(sel.X, imports.slogAliases) {
					checkKey(node.Args[0], consts)
					if name == "Group" {
						scanKVArgs(node.Args, 1, consts)
					}
				}

				// 3. Structured logger calls (Debug/Info/Warn/Error/*Context/Log/With)
				if startIdx, isLog := structuredLogFuncs[name]; isLog && len(node.Args) > startIdx && looksLikeLogger(sel.X, imports.slogAliases, loggers) {
					scanKVArgs(node.Args, startIdx, consts)
				}
			}
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == nil || child == n {
				return true
			}
			walk(child, consts, loggers)
			return false
		})
	}

	walk(file, pkgConsts, make(map[string]bool))
	return out
}

func collectParamLoggers(ft *ast.FuncType, slogAliases map[string]bool, loggers map[string]bool) {
	if ft == nil || ft.Params == nil {
		return
	}
	for _, field := range ft.Params.List {
		if isSlogLoggerType(field.Type, slogAliases) {
			for _, name := range field.Names {
				if name.Name != "_" {
					loggers[name.Name] = true
				}
			}
		}
	}
}

func isSlogLoggerType(expr ast.Expr, slogAliases map[string]bool) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Logger" && isAlias(sel.X, slogAliases)
}

func isSlogAttrExpr(expr ast.Expr, slogAliases map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		return ok && attrConstructors[sel.Sel.Name] && isAlias(sel.X, slogAliases)
	case *ast.CompositeLit:
		sel, ok := e.Type.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Attr" && isAlias(sel.X, slogAliases)
	}
	return false
}

func shadowFieldList(fl *ast.FieldList, consts map[string]string) {
	if fl == nil {
		return
	}
	for _, field := range fl.List {
		for _, name := range field.Names {
			delete(consts, name.Name)
		}
	}
}

func shadowFuncType(ft *ast.FuncType, consts map[string]string) {
	if ft == nil {
		return
	}
	shadowFieldList(ft.Params, consts)
	shadowFieldList(ft.Results, consts)
}

func shadowVarSpecs(gd *ast.GenDecl, consts map[string]string) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, name := range vs.Names {
			delete(consts, name.Name)
		}
	}
}

func shadowExpr(expr ast.Expr, consts map[string]string) {
	if id, ok := expr.(*ast.Ident); ok {
		delete(consts, id.Name)
	}
}

func applyStmtBindings(stmt ast.Stmt, consts map[string]string, loggers map[string]bool, slogAliases map[string]bool) {
	switch s := stmt.(type) {
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			switch gd.Tok {
			case token.CONST:
				collectConstSpecs(gd, consts)
			case token.VAR:
				shadowVarSpecs(gd, consts)
			}
		}
	case *ast.AssignStmt:
		if s.Tok == token.DEFINE {
			for _, lhs := range s.Lhs {
				shadowExpr(lhs, consts)
			}
		}
		for i, lhs := range s.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" || i >= len(s.Rhs) {
				continue
			}
			if looksLikeLogger(s.Rhs[i], slogAliases, loggers) {
				loggers[id.Name] = true
			}
		}
	}
}

func evalStringExpr(expr ast.Expr, consts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return v, true
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return evalStringExpr(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, lok := evalStringExpr(e.X, consts)
		r, rok := evalStringExpr(e.Y, consts)
		if !lok || !rok {
			return "", false
		}
		return l + r, true
	}
	return "", false
}

func isAlias(expr ast.Expr, aliases map[string]bool) bool {
	id, ok := expr.(*ast.Ident)
	return ok && aliases[id.Name]
}

func isLoggingName(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && (id.Name == "logging" || id.Name == "kylog")
}

// looksLikeLogger filters out unrelated methods named Info/Error/Warn/Debug/With/Log on
// non-logger receivers while catching slog (including aliases), logger, log, lg,
// tracked logger parameters/locals, and selector/call chains ending in them.
func looksLikeLogger(expr ast.Expr, slogAliases map[string]bool, loggers map[string]bool) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return loggers[x.Name] || slogAliases[x.Name] || isLoggerName(x.Name)
	case *ast.SelectorExpr:
		return isLoggerName(x.Sel.Name)
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Default", "With", "WithGroup", "Logger", "New":
				return looksLikeLogger(sel.X, slogAliases, loggers) || isAlias(sel.X, slogAliases) || isLoggerName(sel.Sel.Name)
			}
		}
	}
	return false
}

func isLoggerName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "slog" || lower == "log" || lower == "lg" || strings.Contains(lower, "log")
}
