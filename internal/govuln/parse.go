package govuln

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// message is one value of govulncheck's -format json stream. Only the fields
// vsec reads are declared.
type message struct {
	Config *struct {
		ScanMode  string `json:"scan_mode"`
		ScanLevel string `json:"scan_level"`
	} `json:"config"`
	SBOM *struct {
		Modules []struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		} `json:"modules"`
	} `json:"SBOM"`
	OSV *struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
	} `json:"osv"`
	Finding *struct {
		OSV          string  `json:"osv"`
		FixedVersion string  `json:"fixed_version"`
		Trace        []frame `json:"trace"`
	} `json:"finding"`
}

type frame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
}

// modeSource is the scan mode of a source scan in the config message.
const modeSource = "source"

// Strength of a finding, from module level up to a called function.
const (
	levelModule = iota
	levelPackage
	levelSymbol
)

type key struct {
	osv, module, version string
}

type agg struct {
	level int
	fixed string
}

// Parse reads govulncheck's JSON stream and returns one finding per OSV entry and
// module version, with the strongest reachability seen:
//
//   - a symbol-level finding means the vulnerable function is called (source mode)
//     or linked (binary mode);
//   - a module- or package-level finding alone means the vulnerable code is not
//     linked (binary mode) or imported but never called (source mode). Both count
//     as not present: govulncheck reports no path to the vulnerable code.
//
// Entries the database lists for a module but that do not affect its version
// produce no finding message and are left out.
func Parse(r io.Reader) ([]findings.Finding, error) {
	dec := json.NewDecoder(r)
	mode := ""
	aliases := map[string][]string{}
	modules := map[string]string{}
	var frames []finding
	for {
		var m message
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse govulncheck output: %w", err)
		}
		switch {
		case m.Config != nil:
			mode = m.Config.ScanMode
		case m.SBOM != nil:
			for _, mod := range m.SBOM.Modules {
				modules[mod.Path] = mod.Version
			}
		case m.OSV != nil:
			aliases[m.OSV.ID] = m.OSV.Aliases
		case m.Finding != nil:
			if len(m.Finding.Trace) == 0 {
				return nil, fmt.Errorf("govulncheck finding for %s has no trace", m.Finding.OSV)
			}
			frames = append(frames, finding{m.Finding.OSV, m.Finding.FixedVersion, m.Finding.Trace[0]})
		}
	}
	found := map[key]*agg{}
	for _, fr := range frames {
		top := ownModule(fr.top, modules)
		k := key{fr.osv, top.Module, top.Version}
		level := levelModule
		switch {
		case top.Function != "":
			level = levelSymbol
		case top.Package != "":
			level = levelPackage
		}
		a := found[k]
		if a == nil {
			a = &agg{level: -1}
			found[k] = a
		}
		a.level = max(a.level, level)
		if fr.fixed != "" {
			a.fixed = fr.fixed
		}
	}
	keys := make([]key, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.module != b.module {
			return a.module < b.module
		}
		if a.version != b.version {
			return a.version < b.version
		}
		return a.osv < b.osv
	})
	out := make([]findings.Finding, 0, len(keys))
	for _, k := range keys {
		out = append(out, toFinding(k, found[k], aliases[k.osv], mode))
	}
	return out, nil
}

// finding is the part of a govulncheck finding message Parse reads.
type finding struct {
	osv, fixed string
	top        frame
}

// ownModule gives a frame of a package the module that package belongs to:
// of the modules the scan listed, the one with the longest path that is the
// package path or a prefix of it. govulncheck 1.10 takes the first prefix it
// meets in a map instead, so for nested modules such as
// go.opentelemetry.io/otel and go.opentelemetry.io/otel/sdk it names either,
// at random, and a finding moved between them from one scan to the next.
func ownModule(f frame, modules map[string]string) frame {
	if f.Package == "" || isStdlib(f.Module) {
		return f
	}
	best := ""
	for path := range modules {
		if (f.Package == path || strings.HasPrefix(f.Package, path+"/")) && len(path) > len(best) {
			best = path
		}
	}
	if best == "" || best == f.Module {
		return f
	}
	f.Module, f.Version = best, modules[best]
	return f
}

func toFinding(k key, a *agg, aliases []string, mode string) findings.Finding {
	id, others := primaryID(k.osv, aliases)
	f := findings.Finding{
		Ecosystem:    inventory.Go,
		Package:      k.module,
		Version:      k.version,
		ID:           id,
		Aliases:      others,
		Severity:     findings.Unknown,
		FixState:     findings.FixNone,
		Matchers:     []string{findings.MatcherGovulncheck},
		Data:         findings.DataAdvisory,
		Reachability: findings.ReachNotPresent,
		// Callers relabel test and build-only code; a Go module found in a
		// binary or a go.mod ships by default.
		Shipped: true,
	}
	if a.fixed != "" {
		f.FixState, f.FixedIn = findings.FixAvailable, a.fixed
	}
	if isStdlib(k.module) {
		f.Ecosystem = inventory.GoStdlib
		f.Version = semverToGoTag(k.version)
		if f.FixedIn != "" {
			f.FixedIn = semverToGoTag(f.FixedIn)
		}
	}
	if a.level == levelSymbol {
		f.Reachability = findings.ReachPresent
		if mode == modeSource {
			f.Reachability = findings.ReachCalled
		}
	}
	return f
}

func isStdlib(module string) bool {
	return module == "stdlib" || module == "toolchain"
}

// primaryID prefers the first CVE alias, as the other matchers do; every other id,
// the GO id included, becomes an alias.
func primaryID(osv string, aliases []string) (string, []string) {
	primary := osv
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			primary = a
			break
		}
	}
	var others []string
	seen := map[string]bool{primary: true}
	for _, a := range append([]string{osv}, aliases...) {
		if !seen[a] {
			seen[a] = true
			others = append(others, a)
		}
	}
	return primary, others
}

// semverToGoTag turns govulncheck's standard library versions back into Go
// release names, as Syft and Grype report them: v1.27.4 → go1.27.4,
// v1.20.0 → go1.20, v1.21.0 → go1.21.0, v1.28.0-rc.1 → go1.28rc1.
func semverToGoTag(v string) string {
	if !strings.HasPrefix(v, "v") {
		return v
	}
	core, pre, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return "go" + strings.TrimPrefix(v, "v")
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return "go" + strings.TrimPrefix(v, "v")
	}
	tag := "go" + parts[0] + "." + parts[1]
	switch {
	case pre != "":
		// Pre-releases have no patch number: v1.28.0-rc.1 → go1.28rc1.
		tag += strings.ReplaceAll(pre, ".", "")
	case parts[2] != "0" || minor >= 21:
		// Go 1.21 and later name the first release go1.21.0.
		tag += "." + parts[2]
	}
	return tag
}
