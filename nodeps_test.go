package kyprimitives

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// allowed is the module's entire dependency budget.
var allowed = map[string]bool{
	"golang.org/x/crypto": true,
	"golang.org/x/sys":    true,
	// Owner approval, 2026-11-30: IDNA for ssoroute only, with x/text transitive.
	"golang.org/x/net":  true,
	"golang.org/x/text": true,
}

var requireLine = regexp.MustCompile(`^([a-zA-Z0-9._~/-]+\.[a-zA-Z0-9._~/-]+)\s+v`)

const selfModule = "github.com/Busnes-app/ky-primitives"

func TestModuleDependenciesAreAllowlisted(t *testing.T) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\n") {
		text := strings.TrimSpace(line)
		if idx := strings.Index(text, "//"); idx >= 0 {
			text = strings.TrimSpace(text[:idx])
		}
		switch {
		case strings.HasPrefix(text, "replace ") || strings.HasPrefix(text, "exclude "):
			t.Errorf("go.mod:%d: %s", i+1, text)
			continue
		case strings.HasPrefix(text, "module ") || strings.HasPrefix(text, "go ") || strings.HasPrefix(text, "toolchain "):
			continue
		}
		text = strings.TrimPrefix(text, "require ")
		m := requireLine.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if !allowed[m[1]] {
			t.Errorf("go.mod:%d requires %s, which is not in the dependency budget", i+1, m[1])
		}
	}
}

// Scan recursively, including tests and files for other build targets.
func TestPackageDependencyBoundaries(t *testing.T) {
	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// A nested module owns its own dependency budget. Walking into it would
			// make this root-module test reject dependencies its go.mod cannot expose.
			if path != "." {
				if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
					return fs.SkipDir
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			name := d.Name()
			if path != "." && (name == "testdata" || strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		checked++
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			first, _, _ := strings.Cut(imp, "/")
			if !strings.Contains(first, ".") || imp == selfModule || strings.HasPrefix(imp, selfModule+"/") {
				continue
			}
			switch filepath.Dir(path) {
			case "password":
				if strings.HasPrefix(imp, "golang.org/x/crypto/") || strings.HasPrefix(imp, "golang.org/x/sys/") {
					continue
				}
			case "ssoroute":
				if imp == "golang.org/x/net/idna" {
					continue
				}
			}
			t.Errorf("%s imports %s outside its dependency budget", path, imp)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no package files were checked, so this test proves nothing")
	}
	t.Logf("checked %d root module files", checked)
}
