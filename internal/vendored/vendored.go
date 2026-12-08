// Package vendored checks the [[vendored]] entries of a product against its
// Containerfiles and turns them into packages for matching.
package vendored

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jsnjack/secscan/internal/config"
	"github.com/jsnjack/secscan/internal/inventory"
)

// Result is what the check found that does not fail it.
type Result struct {
	Warnings []string
}

var urlPattern = regexp.MustCompile(`https?://[^\s"'\\<>()\[\]{}]+`)

// skipDirs are never searched for Containerfiles.
var skipDirs = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true}

// Check reads every Containerfile and Dockerfile under root. It fails when a
// download matches an entry's url_pattern with another version, or when an entry
// names a source file that does not exist. Downloads from hosts that no entry
// covers are warnings: most are package managers and toolchains, not vendored
// files.
func Check(root string, entries []config.Vendored) (Result, error) {
	var res Result
	if len(entries) == 0 {
		return res, nil
	}
	for _, e := range entries {
		if e.Source == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(e.Source))); err != nil {
			return res, fmt.Errorf("vendored %s: source %s: %w", e.Name, e.Source, err)
		}
		for _, p := range e.Patches {
			if _, err := os.Stat(filepath.Join(root, filepath.Dir(filepath.FromSlash(e.Source)), p)); err != nil {
				if _, err2 := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err2 != nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("vendored %s: patch %s not found", e.Name, p))
				}
			}
		}
	}
	files, err := containerfiles(root)
	if err != nil {
		return res, err
	}
	patterns := make([]*regexp.Regexp, len(entries))
	for i, e := range entries {
		if e.URLPattern != "" {
			patterns[i] = compile(e.URLPattern)
		}
	}
	uncovered := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return res, fmt.Errorf("read %s: %w", f, err)
		}
		rel, err := filepath.Rel(root, f)
		if err != nil {
			rel = f
		}
		for _, u := range urlPattern.FindAllString(string(data), -1) {
			covered := false
			for i, re := range patterns {
				if re == nil {
					continue
				}
				m := re.FindStringSubmatch(u)
				if m == nil {
					continue
				}
				covered = true
				if m[1] != entries[i].Version {
					return res, fmt.Errorf("%s downloads %s %s (%s), but the vendored entry says %s; update the entry", rel, entries[i].Name, m[1], u, entries[i].Version)
				}
			}
			if !covered {
				if parsed, err := url.Parse(u); err == nil && parsed.Host != "" {
					uncovered[parsed.Host] = true
				}
			}
		}
	}
	if len(uncovered) > 0 {
		hosts := make([]string, 0, len(uncovered))
		for h := range uncovered {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		res.Warnings = append(res.Warnings, "Containerfiles download from hosts no vendored entry covers: "+strings.Join(hosts, ", "))
	}
	return res, nil
}

// compile turns "mozilla/pdf.js/releases/download/v{version}/" into a regexp that
// captures the version.
func compile(pattern string) *regexp.Regexp {
	parts := strings.SplitN(pattern, "{version}", 2)
	expr := regexp.QuoteMeta(parts[0]) + `([0-9A-Za-z.+~_-]+?)`
	if len(parts) == 2 {
		rest := strings.ReplaceAll(regexp.QuoteMeta(parts[1]), regexp.QuoteMeta("{version}"), `[0-9A-Za-z.+~_-]+`)
		expr += rest
		if parts[1] == "" {
			expr += `(?:[/"'\s]|$)`
		}
	}
	return regexp.MustCompile(expr)
}

func containerfiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasPrefix(name, "containerfile") || strings.HasPrefix(name, "dockerfile") ||
			strings.HasSuffix(name, ".containerfile") || strings.HasSuffix(name, ".dockerfile") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find Containerfiles in %s: %w", root, err)
	}
	return out, nil
}

// Packages turns the entries into packages; their paths name where they enter
// the image.
func Packages(entries []config.Vendored) []inventory.Package {
	out := make([]inventory.Package, 0, len(entries))
	for _, e := range entries {
		p := inventory.Package{Ecosystem: e.Ecosystem, Name: e.Name, Version: e.Version, Shipped: true}
		if p.Ecosystem == "pypi" {
			p.Ecosystem = inventory.Python
		}
		if e.Source != "" {
			p.Paths = []string{"/" + strings.TrimPrefix(e.Source, "/")}
		}
		out = append(out, p)
	}
	return out
}
