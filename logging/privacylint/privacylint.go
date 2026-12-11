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
	"go/build/constraint"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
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

var knownGOOS = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true, "freebsd": true,
	"hurd": true, "illumos": true, "ios": true, "js": true, "linux": true,
	"netbsd": true, "openbsd": true, "plan9": true, "solaris": true, "wasip1": true,
	"windows": true,
}

var knownGOARCH = map[string]bool{
	"386": true, "amd64": true, "arm": true, "arm64": true, "loong64": true,
	"mips": true, "mips64": true, "mips64le": true, "mipsle": true, "ppc64": true,
	"ppc64le": true, "riscv64": true, "s390x": true, "wasm": true,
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

type globalViolationKey struct {
	file   string
	offset int
	key    string
}

// funcKey identifies a function or method across package boundaries so variadic
// logging-forwarding wrappers can be traced across local packages.
type funcKey struct {
	pkgPath  string
	recvName string
	name     string
}

func funcKeyOf(fn *types.Func) funcKey {
	if fn == nil {
		return funcKey{}
	}
	pkgPath := ""
	if fn.Pkg() != nil {
		pkgPath = fn.Pkg().Path()
	}
	recvName := ""
	if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
		recvName = baseTypeName(sig.Recv().Type())
	}
	return funcKey{pkgPath: pkgPath, recvName: recvName, name: fn.Name()}
}

func baseTypeName(t types.Type) string {
	if t == nil {
		return ""
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj() != nil {
		return named.Obj().Name()
	}
	return ""
}

// ScanDir walks non-test Go files under root, type-checks each package across all
// relevant build contexts with go/types using a module-aware source importer, and
// returns every forbidden log field usage.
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
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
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

	// Shared cross-package table of variadic logging forwarders (pkgPath+recv+name -> variadic start index).
	globalForwarders := make(map[funcKey]int)
	var violations []Violation
	seenViolations := make(map[globalViolationKey]bool)

	for _, k := range pkgOrder {
		files := byPkg[k]
		batches := buildPackageBatches(k.dir, files, fset)
		pkgPath := k.pkg
		if modPath != "" {
			if rel, relErr := filepath.Rel(modRoot, k.dir); relErr == nil && !strings.HasPrefix(rel, "..") {
				if rel == "." {
					pkgPath = modPath
				} else {
					pkgPath = modPath + "/" + filepath.ToSlash(rel)
				}
			}
		}

		for _, batch := range batches {
			imp := newLocalImporter(fset, modRoot, modPath, dirByRel, batch.ctx, globalForwarders)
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
			_, _ = conf.Check(pkgPath, fset, batch.files, info)
			if err := imp.firstLocalError(); err != nil {
				return nil, err
			}

			slicesMap := collectSliceVars(batch.files, info)
			batchForwarders, tracedParams := collectForwarders(batch.files, info, slicesMap, globalForwarders)
			maps.Copy(globalForwarders, batchForwarders)

			for _, file := range batch.files {
				found, scanErr := scanFile(fset, file, info, rules, imp.failedImports, slicesMap, globalForwarders, tracedParams)
				if scanErr != nil {
					return nil, scanErr
				}
				for _, v := range found {
					gk := globalViolationKey{file: v.Position.Filename, offset: v.Position.Offset, key: v.Key}
					if !seenViolations[gk] {
						seenViolations[gk] = true
						violations = append(violations, v)
					}
				}
			}
		}
	}
	return violations, nil
}

type buildBatch struct {
	ctx   build.Context
	files []*ast.File
}

// buildPackageBatches groups a package directory's files into complete per-build-context
// file sets so files sharing non-host build constraints (e.g. //go:build windows or
// //go:build customtag) type-check together with the package's shared untagged files.
func buildPackageBatches(dir string, files []*ast.File, fset *token.FileSet) []buildBatch {
	if len(files) == 0 {
		return nil
	}
	var batches []buildBatch
	covered := make(map[*ast.File]bool, len(files))

	matchWith := func(ctx build.Context) []*ast.File {
		var matched []*ast.File
		for _, f := range files {
			name := filepath.Base(fset.Position(f.Pos()).Filename)
			if ok, err := ctx.MatchFile(dir, name); err == nil && ok {
				matched = append(matched, f)
			}
		}
		return matched
	}

	// 1. Host build context first.
	hostCtx := build.Default
	if matched := matchWith(hostCtx); len(matched) > 0 {
		batches = append(batches, buildBatch{ctx: hostCtx, files: matched})
		for _, f := range matched {
			covered[f] = true
		}
	}

	// 2. For any remaining build-constrained files, synthesize a matching build.Context
	// and type-check the complete file set matching that context.
	var untagged []*ast.File
	fileConstraint := make(map[*ast.File]constraint.Expr, len(files))
	for _, f := range files {
		expr := extractFileConstraint(f)
		fileConstraint[f] = expr
		name := filepath.Base(fset.Position(f.Pos()).Filename)
		if expr == nil && !hasOSArchFilenameSuffix(name) {
			untagged = append(untagged, f)
		}
	}

	for _, f := range files {
		if covered[f] {
			continue
		}
		name := filepath.Base(fset.Position(f.Pos()).Filename)
		ctx := synthesizeBuildContext(fileConstraint[f], name)
		matched := matchWith(ctx)
		if slices.Contains(matched, f) {
			batches = append(batches, buildBatch{ctx: ctx, files: matched})
			for _, m := range matched {
				covered[m] = true
			}
			continue
		}
		// Fallback for non-standard/contradictory constraints (e.g. //go:build ignore):
		// group all uncovered files sharing the same constraint with the untagged files.
		sig := ""
		if fileConstraint[f] != nil {
			sig = fileConstraint[f].String()
		}
		group := slices.Clone(untagged)
		for _, other := range files {
			if covered[other] {
				continue
			}
			osig := ""
			if fileConstraint[other] != nil {
				osig = fileConstraint[other].String()
			}
			if osig == sig {
				group = append(group, other)
				covered[other] = true
			}
		}
		batches = append(batches, buildBatch{ctx: ctx, files: group})
	}
	return batches
}

func extractFileConstraint(file *ast.File) constraint.Expr {
	for _, cg := range file.Comments {
		if cg.Pos() >= file.Package {
			break
		}
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) {
				if expr, err := constraint.Parse(c.Text); err == nil {
					return expr
				}
			}
		}
	}
	for _, cg := range file.Comments {
		if cg.Pos() >= file.Package {
			break
		}
		for _, c := range cg.List {
			if constraint.IsPlusBuild(c.Text) {
				if expr, err := constraint.Parse(c.Text); err == nil {
					return expr
				}
			}
		}
	}
	return nil
}

func hasOSArchFilenameSuffix(name string) bool {
	base := strings.TrimSuffix(name, ".go")
	parts := strings.Split(base, "_")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if knownGOOS[last] || knownGOARCH[last] {
		return true
	}
	return false
}

func synthesizeBuildContext(expr constraint.Expr, filename string) build.Context {
	ctx := build.Default
	ctx.BuildTags = slices.Clone(ctx.BuildTags)
	ctx.ReleaseTags = slices.Clone(ctx.ReleaseTags)

	applyFilenameSuffixes(&ctx, filename)
	if expr == nil {
		return ctx
	}

	var apply func(e constraint.Expr, negated bool)
	apply = func(e constraint.Expr, negated bool) {
		switch x := e.(type) {
		case *constraint.AndExpr:
			apply(x.X, negated)
			apply(x.Y, negated)
		case *constraint.OrExpr:
			// Satisfying either branch satisfies the OrExpr when not negated.
			if !negated {
				apply(x.X, false)
			} else {
				apply(x.X, true)
				apply(x.Y, true)
			}
		case *constraint.NotExpr:
			apply(x.X, !negated)
		case *constraint.TagExpr:
			tag := x.Tag
			if !negated {
				switch {
				case knownGOOS[tag]:
					ctx.GOOS = tag
					if tag == "js" {
						ctx.GOARCH = "wasm"
					}
				case knownGOARCH[tag]:
					ctx.GOARCH = tag
				case tag == "unix":
					if ctx.GOOS == "windows" || ctx.GOOS == "js" || ctx.GOOS == "plan9" {
						ctx.GOOS = "linux"
						ctx.GOARCH = "amd64"
					}
				case strings.HasPrefix(tag, "go1."):
					ensureReleaseTag(&ctx, tag)
				default:
					if !slices.Contains(ctx.BuildTags, tag) {
						ctx.BuildTags = append(ctx.BuildTags, tag)
					}
				}
			} else {
				switch {
				case tag == "unix":
					ctx.GOOS = "windows"
					ctx.GOARCH = "amd64"
				case tag == "linux" && ctx.GOOS == "linux":
					ctx.GOOS = "darwin"
					ctx.GOARCH = "arm64"
				case tag == "windows" && ctx.GOOS == "windows":
					ctx.GOOS = "linux"
					ctx.GOARCH = "amd64"
				case tag == "darwin" && ctx.GOOS == "darwin":
					ctx.GOOS = "linux"
					ctx.GOARCH = "amd64"
				case tag == "js" && ctx.GOOS == "js":
					ctx.GOOS = "linux"
					ctx.GOARCH = "amd64"
				case strings.HasPrefix(tag, "go1."):
					trimReleaseTag(&ctx, tag)
				}
			}
		}
	}
	apply(expr, false)
	return ctx
}

func applyFilenameSuffixes(ctx *build.Context, filename string) {
	base := strings.TrimSuffix(filename, ".go")
	parts := strings.Split(base, "_")
	if len(parts) >= 3 && knownGOOS[parts[len(parts)-2]] && knownGOARCH[parts[len(parts)-1]] {
		ctx.GOOS = parts[len(parts)-2]
		ctx.GOARCH = parts[len(parts)-1]
		return
	}
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if knownGOOS[last] {
			ctx.GOOS = last
		} else if knownGOARCH[last] {
			ctx.GOARCH = last
		}
	}
}

func ensureReleaseTag(ctx *build.Context, tag string) {
	minor, err := strconv.Atoi(strings.TrimPrefix(tag, "go1."))
	if err != nil || minor < 1 || minor > 99 {
		return
	}
	for i := 1; i <= minor; i++ {
		rt := fmt.Sprintf("go1.%d", i)
		if !slices.Contains(ctx.ReleaseTags, rt) {
			ctx.ReleaseTags = append(ctx.ReleaseTags, rt)
		}
	}
}

func trimReleaseTag(ctx *build.Context, tag string) {
	minor, err := strconv.Atoi(strings.TrimPrefix(tag, "go1."))
	if err != nil || minor < 1 {
		return
	}
	var kept []string
	for _, rt := range ctx.ReleaseTags {
		if m, err := strconv.Atoi(strings.TrimPrefix(rt, "go1.")); err == nil && m >= minor {
			continue
		}
		kept = append(kept, rt)
	}
	ctx.ReleaseTags = kept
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
// directly from Go source under modRoot using the active build.Context, and provides a
// synthetic fallback package for ky-primitives/logging so downstream repos resolve
// Declare* calls even without compiled module archives.
type localImporter struct {
	fset          *token.FileSet
	std           types.Importer
	modRoot       string
	modPath       string
	dirByRel      map[string]string
	buildCtx      build.Context
	forwarders    map[funcKey]int
	loaded        map[string]*types.Package
	inProgress    map[string]bool
	localErrs     map[string]error
	failedImports map[string]error
}

func newLocalImporter(fset *token.FileSet, modRoot, modPath string, dirByRel map[string]string, buildCtx build.Context, forwarders map[funcKey]int) *localImporter {
	return &localImporter{
		fset:          fset,
		std:           importer.Default(),
		modRoot:       modRoot,
		modPath:       modPath,
		dirByRel:      dirByRel,
		buildCtx:      buildCtx,
		forwarders:    forwarders,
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
		if match, matchErr := li.buildCtx.MatchFile(dir, name); matchErr == nil && match {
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

	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{
		Importer:                 li,
		Error:                    func(error) {},
		DisableUnusedImportCheck: true,
	}
	pkg, _ := conf.Check(importPath, li.fset, files, info)
	if pkg == nil {
		return nil, fmt.Errorf("failed to type-check %s", dir)
	}
	if li.forwarders != nil {
		slicesMap := collectSliceVars(files, info)
		fwd, _ := collectForwarders(files, info, slicesMap, li.forwarders)
		maps.Copy(li.forwarders, fwd)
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

// sliceVarState tracks statically analyzable elements of a local []any variable
// (composite literals and append calls) so expanded `args...` calls can be flattened.
type sliceVarState struct {
	elems        []ast.Expr
	forwardParam *types.Var // non-nil when built by appending to/with a variadic forwarding param
	known        bool
	opaque       bool
}

func collectSliceVars(files []*ast.File, info *types.Info) map[*types.Var]*sliceVarState {
	states := make(map[*types.Var]*sliceVarState)
	get := func(v *types.Var) *sliceVarState {
		st := states[v]
		if st == nil {
			st = &sliceVarState{}
			states[v] = st
		}
		return st
	}

	isAnySlice := func(t types.Type) bool {
		if t == nil {
			return false
		}
		sl, ok := t.Underlying().(*types.Slice)
		if !ok {
			return false
		}
		iface, ok := sl.Elem().Underlying().(*types.Interface)
		return ok && iface.NumMethods() == 0
	}

	var flattenExpr func(expr ast.Expr) (elems []ast.Expr, fwd *types.Var, ok bool)
	flattenExpr = func(expr ast.Expr) ([]ast.Expr, *types.Var, bool) {
		switch e := expr.(type) {
		case *ast.CompositeLit:
			return slices.Clone(e.Elts), nil, true
		case *ast.Ident:
			if e.Name == "nil" {
				return nil, nil, true
			}
			if v, ok := info.Uses[e].(*types.Var); ok {
				st := states[v]
				if st != nil && st.known && !st.opaque {
					return slices.Clone(st.elems), st.forwardParam, true
				}
				if isAnySlice(v.Type()) && st == nil {
					// Could be a variadic parameter; let collectForwarders verify.
					return nil, v, true
				}
			}
			return nil, nil, false
		case *ast.CallExpr:
			if id, ok := e.Fun.(*ast.Ident); ok {
				if _, isBuiltin := info.Uses[id].(*types.Builtin); isBuiltin {
					switch id.Name {
					case "make":
						// Only treat zero-length slices make([]any, 0[, cap]) as statically empty.
						if len(e.Args) >= 2 {
							if tv, ok := info.Types[e.Args[1]]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int {
								if n, exact := constant.Int64Val(tv.Value); exact && n == 0 {
									return nil, nil, true
								}
							}
						}
						return nil, nil, false
					case "append":
						if len(e.Args) < 1 {
							return nil, nil, false
						}
						baseElems, baseFwd, ok := flattenExpr(e.Args[0])
						if !ok {
							return nil, nil, false
						}
						out := baseElems
						fwd := baseFwd
						rest := e.Args[1:]
						if e.Ellipsis.IsValid() && len(rest) == 1 {
							extra, extraFwd, ok := flattenExpr(rest[0])
							if !ok {
								return nil, nil, false
							}
							if fwd != nil && extraFwd != nil && fwd != extraFwd {
								return nil, nil, false
							}
							if extraFwd != nil {
								fwd = extraFwd
							}
							out = append(out, extra...)
						} else {
							out = append(out, rest...)
						}
						return out, fwd, true
					}
				}
			}
			// Type conversion like []any(nil)
			if len(e.Args) == 1 {
				if id, ok := e.Args[0].(*ast.Ident); ok && id.Name == "nil" {
					return nil, nil, true
				}
			}
			return nil, nil, false
		default:
			return nil, nil, false
		}
	}

	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				for i, name := range node.Names {
					v, ok := info.Defs[name].(*types.Var)
					if !ok || !isAnySlice(v.Type()) {
						continue
					}
					st := get(v)
					if i >= len(node.Values) {
						st.known = true
						continue
					}
					if elems, fwd, ok := flattenExpr(node.Values[i]); ok {
						st.known = true
						st.elems = elems
						st.forwardParam = fwd
					} else {
						st.opaque = true
					}
				}

			case *ast.AssignStmt:
				for i, lhs := range node.Lhs {
					// Index write (s[i] = ...) makes s opaque.
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						if id, ok := idx.X.(*ast.Ident); ok {
							if v, ok := info.Uses[id].(*types.Var); ok && isAnySlice(v.Type()) {
								get(v).opaque = true
							}
						}
						continue
					}
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					var v *types.Var
					if node.Tok == token.DEFINE {
						v, _ = info.Defs[id].(*types.Var)
					}
					if v == nil {
						v, _ = info.Uses[id].(*types.Var)
					}
					if v == nil || !isAnySlice(v.Type()) {
						continue
					}
					st := get(v)
					if i >= len(node.Rhs) {
						st.opaque = true
						continue
					}
					rhs := node.Rhs[i]
					// Handle s = append(s, ...) cleanly even when s already has elems.
					if elems, fwd, ok := flattenExpr(rhs); ok {
						if node.Tok == token.DEFINE || !st.opaque {
							st.known = true
							st.elems = elems
							st.forwardParam = fwd
						}
					} else {
						st.opaque = true
					}
				}

			case *ast.UnaryExpr:
				if node.Op == token.AND {
					if id, ok := node.X.(*ast.Ident); ok {
						if v, ok := info.Uses[id].(*types.Var); ok && isAnySlice(v.Type()) {
							get(v).opaque = true
						}
					}
				}
			}
			return true
		})
	}
	return states
}

// collectForwarders finds variadic functions/methods in files that forward their
// ...any parameter into a slog KV sink (directly or via another forwarding wrapper),
// so every call site to those wrappers is scanned and the forwarded parameter is
// recognized as traced rather than opaque.
func collectForwarders(
	files []*ast.File,
	info *types.Info,
	slicesMap map[*types.Var]*sliceVarState,
	existing map[funcKey]int,
) (map[funcKey]int, map[*types.Var]bool) {
	forwarders := maps.Clone(existing)
	if forwarders == nil {
		forwarders = make(map[funcKey]int)
	}
	tracedParams := make(map[*types.Var]bool)

	type candidate struct {
		fnObj    *types.Func
		key      funcKey
		paramVar *types.Var
		paramIdx int
		body     *ast.BlockStmt
		imports  fileImports
	}
	var cands []candidate
	for _, file := range files {
		imports := parseImports(file)
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			fnObj, ok := info.Defs[fd.Name].(*types.Func)
			if !ok {
				continue
			}
			sig, ok := fnObj.Type().(*types.Signature)
			if !ok || !sig.Variadic() || sig.Params().Len() == 0 {
				continue
			}
			lastIdx := sig.Params().Len() - 1
			paramVar := sig.Params().At(lastIdx)
			sl, ok := paramVar.Type().Underlying().(*types.Slice)
			if !ok {
				continue
			}
			iface, ok := sl.Elem().Underlying().(*types.Interface)
			if !ok || iface.NumMethods() != 0 {
				continue
			}
			cands = append(cands, candidate{
				fnObj:    fnObj,
				key:      funcKeyOf(fnObj),
				paramVar: paramVar,
				paramIdx: lastIdx,
				body:     fd.Body,
				imports:  imports,
			})
		}
	}

	exprForwardsParam := func(expr ast.Expr, paramVar *types.Var) bool {
		if id, ok := expr.(*ast.Ident); ok {
			if v, ok := info.Uses[id].(*types.Var); ok {
				if v == paramVar {
					return true
				}
				if st := slicesMap[v]; st != nil && st.known && !st.opaque && st.forwardParam == paramVar {
					return true
				}
			}
		}
		if call, ok := expr.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "append" && len(call.Args) >= 1 {
				for _, a := range call.Args {
					if aid, ok := a.(*ast.Ident); ok && info.Uses[aid] == paramVar {
						return true
					}
				}
			}
		}
		return false
	}

	changed := true
	for changed {
		changed = false
		for _, c := range cands {
			if _, already := forwarders[c.key]; already {
				tracedParams[c.paramVar] = true
				continue
			}
			forwards := false
			ast.Inspect(c.body, func(n ast.Node) bool {
				if forwards {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok || !call.Ellipsis.IsValid() || len(call.Args) == 0 {
					return true
				}
				last := call.Args[len(call.Args)-1]
				if !exprForwardsParam(last, c.paramVar) {
					return true
				}
				if isKVSinkCall(call, info, c.imports, forwarders) {
					forwards = true
					return false
				}
				return true
			})
			if forwards {
				forwarders[c.key] = c.paramIdx
				tracedParams[c.paramVar] = true
				changed = true
			}
		}
	}

	return forwarders, tracedParams
}

func isKVSinkCall(call *ast.CallExpr, info *types.Info, imports fileImports, forwarders map[funcKey]int) bool {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if obj, ok := info.Uses[fn]; ok && obj != nil {
			if fObj, ok := obj.(*types.Func); ok {
				if fObj.Pkg() != nil && fObj.Pkg().Path() == slogImportPath {
					if _, ok := slogKVFuncs[fObj.Name()]; ok || fObj.Name() == "Group" {
						return true
					}
				}
				if _, ok := forwarders[funcKeyOf(fObj)]; ok {
					return true
				}
			}
			return false
		}
		if imports.slogDot {
			_, ok := slogKVFuncs[fn.Name]
			return ok || fn.Name == "Group"
		}
	case *ast.SelectorExpr:
		name := fn.Sel.Name
		if isSlogPkgCall(fn, info, imports.slogAliases) {
			_, ok := slogKVFuncs[name]
			return ok || name == "Group"
		}
		if fObj, ok := info.Uses[fn.Sel].(*types.Func); ok {
			if _, ok := forwarders[funcKeyOf(fObj)]; ok {
				return true
			}
		}
		if s, ok := info.Selections[fn]; ok && s != nil {
			if fObj, ok := s.Obj().(*types.Func); ok {
				if _, ok := forwarders[funcKeyOf(fObj)]; ok {
					return true
				}
			}
		}
		for _, recvType := range candidateReceiverTypes(fn, info) {
			if isNamedType(recvType, slogImportPath, "Logger") {
				_, ok := slogKVFuncs[name]
				return ok
			}
			if isNamedType(recvType, slogImportPath, "Record") && name == "Add" {
				return true
			}
			if isCustomLoggerWrapper(recvType) {
				_, ok := wrapperKVFuncs[name]
				return ok
			}
		}
	}
	return false
}

type fileImports struct {
	slogAliases    map[string]bool
	loggingAliases map[string]bool
	slogDot        bool
	loggingDot     bool
	byLocalName    map[string]string
	dotPaths       []string
	allPaths       []string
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
		fi.allPaths = append(fi.allPaths, path)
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

func scanFile(
	fset *token.FileSet,
	file *ast.File,
	info *types.Info,
	rules ruleSet,
	failedImports map[string]error,
	slicesMap map[*types.Var]*sliceVarState,
	forwarders map[funcKey]int,
	tracedParams map[*types.Var]bool,
) ([]Violation, error) {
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

	expandEllipsisArgs := func(args []ast.Expr, hasEllipsis bool) ([]ast.Expr, error) {
		if !hasEllipsis || len(args) == 0 {
			return args, nil
		}
		prefix := args[:len(args)-1]
		last := args[len(args)-1]

		// Slices of slog.Attr cannot hide raw string keys; every Attr constructor/literal
		// is already inspected by ast.Inspect.
		if isSlogAttrSliceType(info.TypeOf(last)) {
			return prefix, nil
		}

		var expandExpr func(e ast.Expr) ([]ast.Expr, bool)
		expandExpr = func(e ast.Expr) ([]ast.Expr, bool) {
			switch x := e.(type) {
			case *ast.CompositeLit:
				return slices.Clone(x.Elts), true
			case *ast.Ident:
				if x.Name == "nil" {
					return nil, true
				}
				if v, ok := info.Uses[x].(*types.Var); ok {
					if tracedParams[v] {
						return nil, true
					}
					if st := slicesMap[v]; st != nil && st.known && !st.opaque {
						if st.forwardParam == nil || tracedParams[st.forwardParam] {
							return slices.Clone(st.elems), true
						}
					}
				}
				return nil, false
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) >= 1 {
					if _, isBuiltin := info.Uses[id].(*types.Builtin); isBuiltin {
						base, ok := expandExpr(x.Args[0])
						if !ok {
							return nil, false
						}
						rest := x.Args[1:]
						if x.Ellipsis.IsValid() && len(rest) == 1 {
							extra, ok := expandExpr(rest[0])
							if !ok {
								return nil, false
							}
							return append(base, extra...), true
						}
						return append(base, rest...), true
					}
				}
				return nil, false
			default:
				return nil, false
			}
		}

		expanded, ok := expandExpr(last)
		if !ok {
			return nil, fmt.Errorf("%s: cannot statically inspect expanded variadic logging argument", fset.Position(last.Pos()))
		}
		flat := make([]ast.Expr, 0, len(prefix)+len(expanded))
		flat = append(flat, prefix...)
		flat = append(flat, expanded...)
		return flat, nil
	}

	scanKVArgs := func(args []ast.Expr, start int, hasEllipsis bool) {
		flat, err := expandEllipsisArgs(args, hasEllipsis)
		if err != nil {
			recordErr(err)
			// Still inspect any fixed arguments preceding the unresolved expanded slice.
			if len(args) > 0 {
				flat = args[:len(args)-1]
			} else {
				return
			}
		}
		if len(flat) <= start {
			return
		}
		visited := make([]bool, len(flat)+1)
		var walk func(i int)
		walk = func(i int) {
			if i >= len(flat) || visited[i] {
				return
			}
			visited[i] = true
			arg := flat[i]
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
				checkKey(arg)
				walk(i + 1)
				walk(i + 2)
				return
			}
			if isDefinitelyNonStringNonAttr(arg, info) {
				walk(i + 1)
				return
			}
			checkUnresolved(arg)
			walk(i + 1)
			walk(i + 2)
		}
		walk(start)
	}

	handleSlogFunc := func(name string, args []ast.Expr, hasEllipsis bool) {
		if slogAttrConstructors[name] && len(args) >= 1 {
			checkKey(args[0])
			if name == "Group" {
				scanKVArgs(args, 1, hasEllipsis)
			}
			return
		}
		if start, ok := slogKVFuncs[name]; ok && (len(args) > start || (hasEllipsis && len(args) >= start)) {
			scanKVArgs(args, start, hasEllipsis)
		}
	}

	fileHasFailedExternalImport := func() bool {
		for _, p := range imports.allPaths {
			if _, failed := failedImports[p]; failed {
				return true
			}
		}
		return false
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
			hasEllipsis := node.Ellipsis.IsValid()
			switch fn := node.Fun.(type) {
			case *ast.Ident:
				if obj, ok := info.Uses[fn]; ok && obj != nil {
					if fObj, ok := obj.(*types.Func); ok {
						if fObj.Pkg() != nil {
							switch fObj.Pkg().Path() {
							case loggingImportPath:
								if declareConstructors[fObj.Name()] && len(node.Args) >= 1 {
									checkKey(node.Args[0])
									return true
								}
							case slogImportPath:
								handleSlogFunc(fObj.Name(), node.Args, hasEllipsis)
								return true
							}
						}
						if start, ok := forwarders[funcKeyOf(fObj)]; ok {
							scanKVArgs(node.Args, start, hasEllipsis)
							return true
						}
					}
					return true
				}
				if imports.loggingDot && declareConstructors[fn.Name] && len(node.Args) >= 1 {
					checkKey(node.Args[0])
				} else if imports.slogDot {
					handleSlogFunc(fn.Name, node.Args, hasEllipsis)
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
					handleSlogFunc(name, node.Args, hasEllipsis)
					return true
				}

				// Method expressions like (*slog.Logger).Info(l, "msg", k, v) pass the
				// receiver as Args[0], shifting every parameter index by +1.
				argOffset := 0
				if sel, ok := info.Selections[fn]; ok && sel != nil && sel.Kind() == types.MethodExpr {
					argOffset = 1
				}

				// 3. Forwarded variadic wrapper functions or methods (local or imported local).
				if fObj, ok := info.Uses[fn.Sel].(*types.Func); ok {
					if start, ok := forwarders[funcKeyOf(fObj)]; ok {
						scanKVArgs(node.Args, start+argOffset, hasEllipsis)
						return true
					}
				}
				if sel, ok := info.Selections[fn]; ok && sel != nil {
					if fObj, ok := sel.Obj().(*types.Func); ok {
						if start, ok := forwarders[funcKeyOf(fObj)]; ok {
							scanKVArgs(node.Args, start+argOffset, hasEllipsis)
							return true
						}
					}
				}

				// 4. *log/slog.Logger, *log/slog.Record, and custom logger wrappers (including embedded fields).
				recvs := candidateReceiverTypes(fn, info)
				for _, recvType := range recvs {
					if isNamedType(recvType, slogImportPath, "Logger") {
						if name == "WithGroup" && len(node.Args) > argOffset {
							checkKey(node.Args[argOffset])
							return true
						}
						if start, ok := slogKVFuncs[name]; ok && (len(node.Args) > start+argOffset || hasEllipsis) {
							scanKVArgs(node.Args, start+argOffset, hasEllipsis)
							return true
						}
						return true
					}
					if isNamedType(recvType, slogImportPath, "Record") {
						if name == "Add" && (len(node.Args) > argOffset || hasEllipsis) {
							scanKVArgs(node.Args, argOffset, hasEllipsis)
						}
						return true
					}
				}
				for _, recvType := range recvs {
					if isCustomLoggerWrapper(recvType) {
						if start, ok := wrapperKVFuncs[name]; ok && (len(node.Args) > start+argOffset || hasEllipsis) {
							scanKVArgs(node.Args, start+argOffset, hasEllipsis)
						}
						return true
					}
				}

				// 5. Fail closed when a candidate receiver for a logging-shaped call is
				// unresolved (e.g., broken build-tag set or undeclared identifier) when no
				// external third-party import failure explains it. Package-qualified calls
				// whose package identifier resolved cleanly (e.g. http.Error) have no receiver.
				if id, ok := fn.X.(*ast.Ident); ok {
					if _, isPkg := info.Uses[id].(*types.PkgName); isPkg {
						return true
					}
				}
				if isLoggingMethodCallShape(name, len(node.Args)-argOffset) && allReceiversInvalidOrMissing(recvs) {
					if isUnresolvedIdentExpr(fn.X, info) || !fileHasFailedExternalImport() {
						recordErr(fmt.Errorf("%s: cannot resolve receiver for logging-shaped call %s", fset.Position(fn.Pos()), name))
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

func isLoggingMethodCallShape(name string, argCount int) bool {
	if name == "WithGroup" {
		return argCount >= 1
	}
	if start, ok := slogKVFuncs[name]; ok {
		return argCount > start
	}
	return false
}

func allReceiversInvalidOrMissing(recvs []types.Type) bool {
	if len(recvs) == 0 {
		return true
	}
	for _, r := range recvs {
		if r != nil && r != types.Typ[types.Invalid] {
			return false
		}
	}
	return true
}

func isUnresolvedIdentExpr(expr ast.Expr, info *types.Info) bool {
	id, ok := expr.(*ast.Ident)
	if !ok {
		return false
	}
	_, resolved := info.Uses[id]
	return !resolved
}

// unresolvedKeyError reports an error when a key expression in a logging call cannot be
// resolved — either due to a failed import or an unresolved/invalid identifier or type.
func unresolvedKeyError(fset *token.FileSet, expr ast.Expr, info *types.Info, imports fileImports, failedImports map[string]error) error {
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
					err = fmt.Errorf("%s: cannot resolve log key %s.%s", fset.Position(node.Pos()), id.Name, node.Sel.Name)
					return false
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
				err = fmt.Errorf("%s: cannot resolve log key identifier %s", fset.Position(node.Pos()), node.Name)
				return false
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	if t := info.TypeOf(expr); t == nil || t == types.Typ[types.Invalid] {
		return fmt.Errorf("%s: cannot resolve log key expression type", fset.Position(expr.Pos()))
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

func isSlogAttrSliceType(t types.Type) bool {
	if t == nil {
		return false
	}
	sl, ok := t.Underlying().(*types.Slice)
	return ok && isSlogAttrType(sl.Elem())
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
