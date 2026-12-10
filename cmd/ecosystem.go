package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/engine"
	"github.com/jsnjack/vsec/internal/inventory"

	"github.com/spf13/cobra"
)

// namedEcosystems are the ecosystems vsec names, listed when --ecosystem names
// one that does not exist.
var namedEcosystems = []string{
	inventory.RPM, inventory.Python, inventory.NPM, inventory.Go, inventory.GoStdlib, inventory.Rust,
	inventory.Ruby, inventory.PHP, inventory.Java, inventory.DotNet, inventory.Dart, inventory.Swift,
	inventory.Elixir, inventory.Actions, inventory.Binary,
}

// addEcosystemFlag adds --ecosystem, which scan and report share.
func addEcosystemFlag(c *cobra.Command, names *[]string) {
	c.Flags().StringSliceVar(names, "ecosystem", nil, "Show only findings in these ecosystems, such as rpm,go (go includes go-stdlib); the scan still reads and saves everything")
}

// ecosystemsOf checks the names --ecosystem gave, comma-separated or in
// several flags, and returns them sorted, with go-stdlib added to go: someone
// who asks for Go means the standard library too.
func ecosystemsOf(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if !engine.IsEcosystem(n) {
			return nil, fmt.Errorf("unknown --ecosystem %q: use %s, or another Syft package type such as terraform", n, strings.Join(namedEcosystems, ", "))
		}
		out = append(out, n)
		if n == inventory.Go {
			out = append(out, inventory.GoStdlib)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
