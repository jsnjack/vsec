package engine

import "runtime/debug"

// ToolVersions returns the versions of Syft, Grype, stereoscope and govulncheck
// linked into this binary, for inventory manifests.
func ToolVersions() map[string]string {
	out := map[string]string{}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return out
	}
	names := map[string]string{
		"github.com/anchore/syft":        "syft",
		"github.com/anchore/grype":       "grype",
		"github.com/anchore/stereoscope": "stereoscope",
		"golang.org/x/vuln":              "govulncheck",
	}
	for _, dep := range info.Deps {
		if name, ok := names[dep.Path]; ok {
			out[name] = dep.Version
		}
	}
	return out
}
