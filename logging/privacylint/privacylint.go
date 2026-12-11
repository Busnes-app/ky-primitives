// Package privacylint provides a reusable Go AST + go/types test helper that guards
// against logging PII, raw IP addresses, or credentials as structured log field names.
//
// Products import this package in a single *_test.go file and call
// privacylint.AssertNoPIIFields(t, ".", privacylint.Options{}) so CI blocks regressions
// before code is merged.
package privacylint

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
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

// defaultAllowedKeys are narrow built-in exemptions for approved non-PII, non-secret
// suite vocabulary keys whose compound tokens would otherwise match a forbidden term.
// ExtraForbidden overrides these; AllowKeys adds more.
var defaultAllowedKeys = map[string]bool{
	"ip_hash":         true,
	"ip_bucket":       true,
	"ip_hash_bucket":  true,
	"share_index":     true,
	"share_count":     true,
	"share_threshold": true,
	"total_shares":    true,
	"body_bytes":      true,
	"body_size":       true,
	"body_len":        true,
	"body_length":     true,
}

var forbiddenSingleTokens = map[string]string{
	"ip":            "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
	"ips":           "raw IP addresses must not be logged; use ip_hash from ky-primitives/iphash",
	"password":      "credentials must never be logged",
	"passwords":     "credentials must never be logged",
	"passwd":        "credentials must never be logged",
	"secret":        "secrets must never be logged",
	"secrets":       "secrets must never be logged",
	"token":         "tokens must never be logged",
	"tokens":        "tokens must never be logged",
	"credential":    "credentials must never be logged",
	"credentials":   "credentials must never be logged",
	"authorization": "Authorization headers carry credentials",
	"cookie":        "cookies carry session credentials",
	"cookies":       "cookies carry session credentials",
	"email":         "email addresses are PII; log opaque user_id instead",
	"emails":        "email addresses are PII; log opaque user_id instead",
	"username":      "usernames are PII; log opaque user_id instead",
	"usernames":     "usernames are PII; log opaque user_id instead",
	"qname":         "DNS query names are browsing-history PII",
	"sender":        "sender addresses are correspondence PII",
	"senders":       "sender addresses are correspondence PII",
	"recipient":     "recipient addresses are correspondence PII",
	"recipients":    "recipient addresses are correspondence PII",
	"subject":       "subject lines are user content",
	"subjects":      "subject lines are user content",
	"body":          "message bodies are user content",
	"bodies":        "message bodies are user content",
	"snippet":       "message snippets are user content",
	"snippets":      "message snippets are user content",
	"share":         "custodian share values must never be logged",
	"shares":        "custodian share values must never be logged",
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
	allow := maps.Clone(defaultAllowedKeys)
	for k, why := range opts.ExtraForbidden {
		raw := strings.ToLower(strings.TrimSpace(k))
		norm := normalizeKey(k)
		exact[raw] = why
		exact[norm] = why
		delete(allow, raw)
		delete(allow, norm)
	}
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

// ScanDir walks non-test Go files under root, type-checks each package with go/types
// using a module-aware source importer, and returns every forbidden log field usage.
func ScanDir(root string, opts Options) ([]Violation, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve root %q: %w", root, err)
	}
	modRoot, modPath, err := findModule(absRoot)
	if err != nil {
		return nil, err
	}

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
	dirByRel := make(map[string]string)
	var pkgOrder []pkgKey

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path == absRoot {
				return nil
			}
			name := d.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") {
				return fs.SkipDir
			}
			rel, relErr := filepath.Rel(absRoot, path)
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
		dir := filepath.Dir(path)
		if rel, relErr := filepath.Rel(absRoot, dir); relErr == nil {
			dirByRel[filepath.ToSlash(rel)] = dir
		}
		k := pkgKey{dir: dir, pkg: file.Name.Name}
		if _, seen := byPkg[k]; !seen {
			pkgOrder = append(pkgOrder, k)
		}
		byPkg[k] = append(byPkg[k], file)
		return nil
	})
	if err != nil {
		return nil, err
	}

	imp := newLocalImporter(fset, modRoot, modPath, dirByRel)

	var violations []Violation
	for _, k := range pkgOrder {
		files := byPkg[k]
		active, excluded := partitionBuildFiles(k.dir, files, fset)

		checkBatch := func(batch []*ast.File) error {
			info := &types.Info{
				Types:      make(map[ast.Expr]types.TypeAndValue),
				Defs:       make(map[*ast.Ident]types.Object),
				Uses:       make(map[*ast.Ident]types.Object),
				Selections: make(map[*ast.SelectorExpr]*types.Selection),
			}
			conf := types.Config{
				Importer:                 imp,
				Error:                    func(error) {}, // third-party modules may be absent from gc archives
				DisableUnusedImportCheck: true,
			}
			_, _ = conf.Check(k.pkg, fset, batch, info)
			if err := imp.firstLocalError(); err != nil {
				return err
			}
			for _, file := range batch {
				found, scanErr := scanFile(fset, file, info, rules, imp.failedImports)
				if scanErr != nil {
					return scanErr
				}
				violations = append(violations, found...)
			}
			return nil
		}

		if len(active) > 0 {
			if err := checkBatch(active); err != nil {
				return nil, err
			}
			for _, f := range excluded {
				if err := checkBatch([]*ast.File{f}); err != nil {
					return nil, err
				}
			}
		} else {
			if err := checkBatch(files); err != nil {
				return nil, err
			}
		}
	}
	return violations, nil
}

// partitionBuildFiles splits a package's parsed files into those matching build.Default
// and those excluded by build tags (e.g. non-host OS or newer Go version files), so
// cross-platform packages type-check cleanly without redeclaration collisions while
// still scanning every source file.
func partitionBuildFiles(dir string, files []*ast.File, fset *token.FileSet) (active, excluded []*ast.File) {
	for _, f := range files {
		name := filepath.Base(fset.Position(f.Pos()).Filename)
		match, err := build.Default.MatchFile(dir, name)
		if err == nil && match {
			active = append(active, f)
		} else {
			excluded = append(excluded, f)
		}
	}
	return active, excluded
}

// findModule walks upward from dir looking for go.mod and returns the module root
// directory and declared module path. If no go.mod is found, both strings are empty.
func findModule(dir string) (string, string, error) {
	cur := dir
	for {
		modFile := filepath.Join(cur, "go.mod")
		f, err := os.Open(modFile)
		if err == nil {
			modPath, parseErr := parseModulePath(f)
			_ = f.Close()
			if parseErr != nil {
				return "", "", fmt.Errorf("parse %s: %w", modFile, parseErr)
			}
			return cur, modPath, nil
		}
		if !os.IsNotExist(err) {
			return "", "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", "", nil
		}
		cur = parent
	}
}

func parseModulePath(f *os.File) (string, error) {
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if !strings.HasPrefix(line, "module ") && !strings.HasPrefix(line, "module\t") {
			continue
		}
		rest := strings.TrimSpace(line[len("module"):])
		if strings.HasPrefix(rest, `"`) {
			unquoted, err := strconv.Unquote(rest)
			if err != nil {
				return "", err
			}
			return unquoted, nil
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			return fields[0], nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", nil
}

// localImporter resolves stdlib packages via importer.Default(), module-local packages
// directly from Go source under modRoot, and provides a synthetic fallback package for
// ky-primitives/logging so downstream repos resolve Declare* calls even without compiled
// module archives.
type localImporter struct {
	fset          *token.FileSet
	std           types.Importer
	modRoot       string
	modPath       string
	dirByRel      map[string]string
	loaded        map[string]*types.Package
	inProgress    map[string]bool
	localErrs     map[string]error
	failedImports map[string]error
}

func newLocalImporter(fset *token.FileSet, modRoot, modPath string, dirByRel map[string]string) *localImporter {
	return &localImporter{
		fset:          fset,
		std:           importer.Default(),
		modRoot:       modRoot,
		modPath:       modPath,
		dirByRel:      dirByRel,
		loaded:        make(map[string]*types.Package),
		inProgress:    make(map[string]bool),
		localErrs:     make(map[string]error),
		failedImports: make(map[string]error),
	}
}

func (li *localImporter) isModuleLocal(importPath string) bool {
	if li.modPath == "" {
		return false
	}
	return importPath == li.modPath || strings.HasPrefix(importPath, li.modPath+"/")
}

func (li *localImporter) firstLocalError() error {
	for path, err := range li.localErrs {
		return fmt.Errorf("resolve local import %q: %w", path, err)
	}
	return nil
}

func (li *localImporter) Import(importPath string) (*types.Package, error) {
	if pkg, ok := li.loaded[importPath]; ok {
		return pkg, nil
	}
	if err, ok := li.localErrs[importPath]; ok {
		return nil, err
	}

	// 1. Module-local packages are loaded directly from source; any failure is recorded
	// so ScanDir fails closed rather than silently missing imported constants or loggers.
	if li.isModuleLocal(importPath) {
		rel := strings.TrimPrefix(importPath, li.modPath)
		rel = strings.TrimPrefix(rel, "/")
		dir := li.modRoot
		if rel != "" {
			dir = filepath.Join(li.modRoot, filepath.FromSlash(rel))
		}
		pkg, err := li.loadFromDir(importPath, dir)
		if err != nil {
			li.localErrs[importPath] = err
			li.failedImports[importPath] = err
			return nil, err
		}
		return pkg, nil
	}

	// 2. When scanning a fixture without go.mod, match an unambiguous relative subdir.
	if li.modPath == "" {
		if dir, ok := li.matchUniqueSubdir(importPath); ok {
			pkg, err := li.loadFromDir(importPath, dir)
			if err != nil {
				li.localErrs[importPath] = err
				li.failedImports[importPath] = err
				return nil, err
			}
			return pkg, nil
		}
	}

	// 3. Stdlib and compiled packages via importer.Default().
	pkg, err := li.std.Import(importPath)
	if err == nil {
		li.loaded[importPath] = pkg
		return pkg, nil
	}

	// 4. Synthetic fallback for ky-primitives/logging in downstream consumer repos so
	// both qualified and dot-imported Declare* calls resolve through go/types.
	if importPath == loggingImportPath {
		pkg = syntheticLoggingPackage()
		li.loaded[importPath] = pkg
		return pkg, nil
	}

	li.failedImports[importPath] = err
	return nil, err
}

func (li *localImporter) matchUniqueSubdir(importPath string) (string, bool) {
	var match string
	for rel, dir := range li.dirByRel {
		if rel == "." {
			continue
		}
		if importPath == rel || strings.HasSuffix(importPath, "/"+rel) {
			if match != "" && match != dir {
				return "", false
			}
			match = dir
		}
	}
	return match, match != ""
}

func (li *localImporter) loadFromDir(importPath, dir string) (*types.Package, error) {
	if li.inProgress[importPath] {
		return nil, fmt.Errorf("import cycle involving %q", importPath)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var allFiles, activeFiles []*ast.File
	var pkgName string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		file, parseErr := parser.ParseFile(li.fset, full, nil, 0)
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s: %w", full, parseErr)
		}
		if pkgName == "" {
			pkgName = file.Name.Name
		}
		if file.Name.Name != pkgName {
			continue
		}
		allFiles = append(allFiles, file)
		if match, matchErr := build.Default.MatchFile(dir, name); matchErr == nil && match {
			activeFiles = append(activeFiles, file)
		}
	}
	if len(allFiles) == 0 {
		return nil, fmt.Errorf("no Go source files in %s", dir)
	}
	files := activeFiles
	if len(files) == 0 {
		files = allFiles
	}

	li.inProgress[importPath] = true
	defer delete(li.inProgress, importPath)

	conf := types.Config{
		Importer:                 li,
		Error:                    func(error) {},
		DisableUnusedImportCheck: true,
	}
	pkg, _ := conf.Check(importPath, li.fset, files, nil)
	if pkg == nil {
		return nil, fmt.Errorf("failed to type-check %s", dir)
	}
	li.loaded[importPath] = pkg
	return pkg, nil
}

func syntheticLoggingPackage() *types.Package {
	pkg := types.NewPackage(loggingImportPath, "logging")
	fieldName := types.NewTypeName(token.NoPos, pkg, "Field", nil)
	fieldType := types.NewNamed(fieldName, types.NewStruct(nil, nil), nil)
	pkg.Scope().Insert(fieldName)

	strParam := types.NewTuple(types.NewVar(token.NoPos, pkg, "name", types.Typ[types.String]))
	addDeclare := func(fnName string, argType types.Type) {
		ctorSig := types.NewSignatureType(
			nil, nil, nil,
			types.NewTuple(types.NewVar(token.NoPos, pkg, "v", argType)),
			types.NewTuple(types.NewVar(token.NoPos, pkg, "", fieldType)),
			false,
		)
		sig := types.NewSignatureType(
			nil, nil, nil,
			strParam,
			types.NewTuple(types.NewVar(token.NoPos, pkg, "", ctorSig)),
			false,
		)
		pkg.Scope().Insert(types.NewFunc(token.NoPos, pkg, fnName, sig))
	}
	addDeclare("DeclareString", types.Typ[types.String])
	addDeclare("DeclareInt", types.Typ[types.Int64])
	addDeclare("DeclareBool", types.Typ[types.Bool])
	addDeclare("DeclareTime", types.Universe.Lookup("any").Type())
	addDeclare("DeclareDuration", types.Typ[types.Int64])
	pkg.MarkComplete()
	return pkg
}

type fileImports struct {
	slogAliases    map[string]bool
	loggingAliases map[string]bool
	slogDot        bool
	loggingDot     bool
	byLocalName    map[string]string // local import alias (or default pkg base name) -> import path
	dotPaths       []string
}

func parseImports(file *ast.File) fileImports {
	fi := fileImports{
		slogAliases:    make(map[string]bool),
		loggingAliases: make(map[string]bool),
		byLocalName:    make(map[string]string),
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
			if alias == "_" {
				continue
			}
			if alias == "." {
				fi.dotPaths = append(fi.dotPaths, path)
				if path == slogImportPath {
					fi.slogDot = true
				} else if path == loggingImportPath {
					fi.loggingDot = true
				}
				continue
			}
		}
		localName := alias
		if localName == "" {
			if slash := strings.LastIndexByte(path, '/'); slash >= 0 {
				localName = path[slash+1:]
			} else {
				localName = path
			}
		}
		fi.byLocalName[localName] = path
		switch path {
		case slogImportPath:
			fi.slogAliases[localName] = true
		case loggingImportPath:
			fi.loggingAliases[localName] = true
		}
	}
	return fi
}

type violationKey struct {
	pos token.Pos
	key string
}

func scanFile(fset *token.FileSet, file *ast.File, info *types.Info, rules ruleSet, failedImports map[string]error) ([]Violation, error) {
	imports := parseImports(file)
	var out []Violation
	seen := make(map[violationKey]bool)
	var firstErr error

	recordErr := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}

	checkUnresolved := func(expr ast.Expr) {
		if err := unresolvedKeyError(fset, expr, info, imports, failedImports); err != nil {
			recordErr(err)
		}
	}

	checkKey := func(expr ast.Expr) {
		key, ok := evalTypedString(expr, info)
		if !ok {
			checkUnresolved(expr)
			return
		}
		if why, bad := rules.check(key); bad {
			vk := violationKey{pos: expr.Pos(), key: key}
			if !seen[vk] {
				seen[vk] = true
				out = append(out, Violation{
					Position: fset.Position(expr.Pos()),
					Key:      key,
					Reason:   why,
				})
			}
		}
	}

	scanKVArgs := func(args []ast.Expr, start int) {
		visited := make([]bool, len(args)+1)
		var walk func(i int)
		walk = func(i int) {
			if i >= len(args) || visited[i] {
				return
			}
			visited[i] = true
			arg := args[i]
			if isSlogAttrArg(arg, info, imports) {
				walk(i + 1)
				return
			}
			if isPlainStringArg(arg, info) {
				checkKey(arg)
				walk(i + 2)
				return
			}
			if isNamedStringArg(arg, info) {
				// Named string types evaluate as strings in constant expressions but hit
				// slog's default (!BADKEY, 1-slot) branch at runtime; inspect as key and
				// explore both alignments.
				checkKey(arg)
				walk(i + 1)
				walk(i + 2)
				return
			}
			if isDefinitelyNonStringNonAttr(arg, info) {
				// slog turns concrete non-string, non-Attr values into a single !BADKEY attr.
				walk(i + 1)
				return
			}
			// Ambiguous argument (e.g. interface/any or unresolved type): at runtime slog
			// consumes 1 slot (Attr or !BADKEY) or 2 slots (string key + value). Explore
			// both valid alignments in O(n) via visited.
			checkUnresolved(arg)
			walk(i + 1)
			walk(i + 2)
		}
		walk(start)
	}

	handleSlogFunc := func(name string, args []ast.Expr) {
		if slogAttrConstructors[name] && len(args) >= 1 {
			checkKey(args[0])
			if name == "Group" {
				scanKVArgs(args, 1)
			}
			return
		}
		if start, ok := slogKVFuncs[name]; ok && len(args) > start {
			scanKVArgs(args, start)
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isSlogAttrType(info.TypeOf(node)) || isSlogAttrCompositeAST(node, info, imports) {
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
			switch fn := node.Fun.(type) {
			case *ast.Ident:
				// Dot-imported log/slog or ky-primitives/logging functions.
				if obj, ok := info.Uses[fn]; ok && obj != nil {
					if fObj, ok := obj.(*types.Func); ok && fObj.Pkg() != nil {
						switch fObj.Pkg().Path() {
						case loggingImportPath:
							if declareConstructors[fObj.Name()] && len(node.Args) >= 1 {
								checkKey(node.Args[0])
							}
						case slogImportPath:
							handleSlogFunc(fObj.Name(), node.Args)
						}
					}
					return true
				}
				// Type info unavailable for identifier: only fall back when dot-imported.
				if imports.loggingDot && declareConstructors[fn.Name] && len(node.Args) >= 1 {
					checkKey(node.Args[0])
				} else if imports.slogDot {
					handleSlogFunc(fn.Name, node.Args)
				}
				return true

			case *ast.SelectorExpr:
				name := fn.Sel.Name

				// 1. ky-primitives/logging.Declare*(key)
				if declareConstructors[name] && len(node.Args) >= 1 && isLoggingCall(fn, info, imports.loggingAliases) {
					checkKey(node.Args[0])
					return true
				}

				// 2. log/slog package functions (including aliased imports)
				if isSlogPkgCall(fn, info, imports.slogAliases) {
					handleSlogFunc(name, node.Args)
					return true
				}

				// 3. *log/slog.Logger, *log/slog.Record, and custom logger wrappers (including embedded fields).
				// Check stdlib slog types across all candidate receivers before wrapper-name heuristics
				// so a wrapper embedding *slog.Logger still resolves With/WithGroup/Log.
				recvs := candidateReceiverTypes(fn, info)
				for _, recvType := range recvs {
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
					if isNamedType(recvType, slogImportPath, "Record") {
						if name == "Add" && len(node.Args) > 0 {
							scanKVArgs(node.Args, 0)
						}
						return true
					}
				}
				for _, recvType := range recvs {
					if isCustomLoggerWrapper(recvType) {
						if start, ok := wrapperKVFuncs[name]; ok && len(node.Args) > start {
							scanKVArgs(node.Args, start)
						}
						return true
					}
				}
			}
		}
		return true
	})

	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// unresolvedKeyError reports an error when a key expression in a logging call cannot be
// resolved because it depends directly or transitively on an import that failed to load.
func unresolvedKeyError(fset *token.FileSet, expr ast.Expr, info *types.Info, imports fileImports, failedImports map[string]error) error {
	if len(failedImports) == 0 {
		return nil
	}
	var err error
	ast.Inspect(expr, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				if _, resolved := info.Uses[id]; !resolved {
					if impPath, ok := imports.byLocalName[id.Name]; ok {
						if impErr, failed := failedImports[impPath]; failed {
							err = fmt.Errorf("%s: cannot resolve log key %s.%s (import %q failed: %v)", fset.Position(node.Pos()), id.Name, node.Sel.Name, impPath, impErr)
							return false
						}
					}
				}
			}
		case *ast.Ident:
			if _, resolved := info.Uses[node]; !resolved {
				for _, dotPath := range imports.dotPaths {
					if impErr, failed := failedImports[dotPath]; failed {
						err = fmt.Errorf("%s: cannot resolve log key %s (dot import %q failed: %v)", fset.Position(node.Pos()), node.Name, dotPath, impErr)
						return false
					}
				}
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	if t := info.TypeOf(expr); t == nil || t == types.Typ[types.Invalid] {
		return fmt.Errorf("%s: cannot resolve log key type with unresolved imports", fset.Position(expr.Pos()))
	}
	return nil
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

func isPlainStringArg(expr ast.Expr, info *types.Info) bool {
	if tv, ok := info.Types[expr]; ok {
		if tv.Type != nil {
			if basic, ok := types.Unalias(tv.Type).(*types.Basic); ok && (basic.Info()&types.IsString != 0) {
				return true
			}
		} else if tv.Value != nil && tv.Value.Kind() == constant.String {
			return true
		}
	}
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return true
	}
	return false
}

func isNamedStringArg(expr ast.Expr, info *types.Info) bool {
	if tv, ok := info.Types[expr]; ok && tv.Type != nil {
		if _, isBasic := types.Unalias(tv.Type).(*types.Basic); !isBasic {
			if basic, ok := tv.Type.Underlying().(*types.Basic); ok && (basic.Info()&types.IsString != 0) {
				return true
			}
		}
	}
	return false
}

func isDefinitelyNonStringNonAttr(expr ast.Expr, info *types.Info) bool {
	t := info.TypeOf(expr)
	if t == nil {
		return false
	}
	if isSlogAttrType(t) {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		if u.Kind() == types.Invalid {
			return false
		}
		if u.Info()&types.IsString != 0 {
			return false
		}
		return true
	case *types.Interface, *types.TypeParam:
		return false
	default:
		return true
	}
}

func isSlogAttrArg(expr ast.Expr, info *types.Info, imports fileImports) bool {
	if t := info.TypeOf(expr); isSlogAttrType(t) {
		return true
	}
	switch e := expr.(type) {
	case *ast.CallExpr:
		switch fn := e.Fun.(type) {
		case *ast.SelectorExpr:
			return slogAttrConstructors[fn.Sel.Name] && isSlogPkgCall(fn, info, imports.slogAliases)
		case *ast.Ident:
			if obj, ok := info.Uses[fn]; ok && obj != nil {
				fObj, ok := obj.(*types.Func)
				return ok && fObj.Pkg() != nil && fObj.Pkg().Path() == slogImportPath && slogAttrConstructors[fObj.Name()]
			}
			return imports.slogDot && slogAttrConstructors[fn.Name]
		}
	case *ast.CompositeLit:
		return isSlogAttrCompositeAST(e, info, imports)
	}
	return false
}

func isSlogAttrCompositeAST(lit *ast.CompositeLit, info *types.Info, imports fileImports) bool {
	switch t := lit.Type.(type) {
	case *ast.SelectorExpr:
		if t.Sel.Name != "Attr" {
			return false
		}
		id, ok := t.X.(*ast.Ident)
		return ok && isPkgIdent(id, info, slogImportPath, imports.slogAliases)
	case *ast.Ident:
		if t.Name != "Attr" {
			return false
		}
		if obj, ok := info.Uses[t]; ok && obj != nil {
			tn, ok := obj.(*types.TypeName)
			return ok && tn.Pkg() != nil && tn.Pkg().Path() == slogImportPath
		}
		return imports.slogDot
	}
	return false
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

func candidateReceiverTypes(sel *ast.SelectorExpr, info *types.Info) []types.Type {
	var out []types.Type
	if s, ok := info.Selections[sel]; ok && s != nil {
		if recv := s.Recv(); recv != nil {
			out = append(out, recv)
		}
		if fn, ok := s.Obj().(*types.Func); ok {
			if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
				out = append(out, sig.Recv().Type())
			}
		}
		return out
	}
	if t := info.TypeOf(sel.X); t != nil {
		out = append(out, t)
	}
	return out
}

func isPkgIdent(id *ast.Ident, info *types.Info, targetPath string, aliases map[string]bool) bool {
	if obj, ok := info.Uses[id]; ok && obj != nil {
		pkgName, ok := obj.(*types.PkgName)
		return ok && pkgName.Imported() != nil && pkgName.Imported().Path() == targetPath
	}
	return aliases[id.Name]
}

func isSlogPkgCall(sel *ast.SelectorExpr, info *types.Info, slogAliases map[string]bool) bool {
	id, ok := sel.X.(*ast.Ident)
	return ok && isPkgIdent(id, info, slogImportPath, slogAliases)
}

func isLoggingCall(sel *ast.SelectorExpr, info *types.Info, loggingAliases map[string]bool) bool {
	id, ok := sel.X.(*ast.Ident)
	return ok && isPkgIdent(id, info, loggingImportPath, loggingAliases)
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
