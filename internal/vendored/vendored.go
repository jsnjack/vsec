// Package vendored checks the [[vendored]] entries of a product against its
// Containerfiles and turns them into packages for matching.
package vendored

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/discover"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Result is what the check found that does not fail it.
type Result struct {
	Warnings []string
}

// urlPattern finds the URLs in a Containerfile, with the ${NAME} variables
// that no ARG or ENV gives a value.
var urlPattern = regexp.MustCompile(`https?://(?:\$\{[^}\s"']*\}|[^\s"'\\<>()\[\]{}])+`)

// versionExpr matches a version in a URL, or a variable that holds one.
const versionExpr = `(?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|[0-9A-Za-z.+~_-])+`

// Check reads every Containerfile and Dockerfile under root, with the values
// of their ARG and ENV instructions put in. It fails when a download matches
// an entry's url_pattern with another version, or with a version in a
// variable that has no value, and when an entry names a source file that
// does not exist. Downloads from hosts that no entry covers are warnings:
// most are package managers and toolchains, not vendored files.
func Check(root string, files []string, entries []config.Vendored) (Result, error) {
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
	containers := containerfiles(root, files)
	patterns := make([]*regexp.Regexp, len(entries))
	for i, e := range entries {
		if e.URLPattern != "" {
			patterns[i] = compile(e.URLPattern)
		}
	}
	uncovered := map[string]bool{}
	for _, f := range containers {
		data, err := os.ReadFile(f)
		if err != nil {
			return res, fmt.Errorf("read %s: %w", f, err)
		}
		rel, err := filepath.Rel(root, f)
		if err != nil {
			rel = f
		}
		for _, u := range urlPattern.FindAllString(expandVariables(data), -1) {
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
				if strings.Contains(m[1], "$") {
					return res, fmt.Errorf("%s downloads %s from %s, whose version %s has no value vsec can read; set it with an ARG default or an ENV, or write the version in the URL", rel, entries[i].Name, u, m[1])
				}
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
// captures the version, or the variable that holds it.
func compile(pattern string) *regexp.Regexp {
	parts := strings.SplitN(pattern, "{version}", 2)
	expr := regexp.QuoteMeta(parts[0]) + `(` + versionExpr + `?)`
	if len(parts) == 2 {
		rest := strings.ReplaceAll(regexp.QuoteMeta(parts[1]), regexp.QuoteMeta("{version}"), versionExpr)
		expr += rest
		if parts[1] == "" {
			expr += `(?:[/"'\s]|$)`
		}
	}
	return regexp.MustCompile(expr)
}

// expandVariables returns a Containerfile's text with each variable that an
// ARG default or an ENV value in scope gives a value replaced by it, as the
// build does: in a stage, the ARGs and ENVs before the line and the ARGs
// before the first FROM that the stage declares again. A variable without a
// value is left in, so a URL that holds it cannot pass as one of another
// version.
func expandVariables(data []byte) string {
	text := strings.ReplaceAll(string(data), "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	global := map[string]string{}
	var stage map[string]string // nil before the first FROM
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		vars := stage
		if vars == nil {
			vars = global
		}
		lines[i], _ = discover.Expand(line, vars)
		fields := strings.Fields(lines[i])
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			stage = map[string]string{}
		case "ARG":
			for _, a := range fields[1:] {
				name, value, ok := strings.Cut(a, "=")
				switch {
				case ok:
					vars[name] = strings.Trim(value, `"'`)
				case stage != nil && global[name] != "":
					stage[name] = global[name]
				}
			}
		case "ENV":
			if !strings.Contains(fields[1], "=") { // the old form: ENV NAME value
				vars[fields[1]] = strings.Join(fields[2:], " ")
				continue
			}
			for _, e := range fields[1:] {
				if name, value, ok := strings.Cut(e, "="); ok {
					vars[name] = strings.Trim(value, `"'`)
				}
			}
		}
	}
	return strings.Join(lines, "\n")
}

// containerfiles picks the Containerfiles and Dockerfiles among the scanned
// files, relative to root, and returns their paths.
func containerfiles(root string, files []string) []string {
	var out []string
	for _, f := range files {
		name := strings.ToLower(path.Base(f))
		if strings.HasPrefix(name, "containerfile") || strings.HasPrefix(name, "dockerfile") ||
			strings.HasSuffix(name, ".containerfile") || strings.HasSuffix(name, ".dockerfile") {
			out = append(out, filepath.Join(root, filepath.FromSlash(f)))
		}
	}
	return out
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
