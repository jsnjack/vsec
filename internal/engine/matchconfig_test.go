package engine

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/version"
)

// cliOnlyMatchSettings are Grype CLI match settings that its getMatcherConfig
// does not pass to the matchers: Grype matches JVMs with the stock matcher.
var cliOnlyMatchSettings = []string{"JVM"}

// cliConstants are the values the CLI's defaults name.
var cliConstants = map[string]any{
	"true":                     true,
	"false":                    false,
	"MissingEpochStrategyAuto": version.MissingEpochStrategyAuto,
	"MissingEpochStrategyZero": version.MissingEpochStrategyZero,
}

// vsec matches with the Grype CLI's default settings, so that it finds what a
// customer's grype finds. The comparison goes by field name, so a Grype
// upgrade that changes a default or adds a setting fails here.
func TestMatcherConfigIsGrypeCLIDefault(t *testing.T) {
	cli := cliMatchDefaults(t)
	got := reflect.ValueOf(matcherConfig())
	for i := range got.NumField() {
		matcherName := got.Type().Field(i).Name
		t.Run(matcherName, func(t *testing.T) {
			want, ok := cli[matcherName]
			if !ok {
				t.Fatalf("the Grype CLI has no default for the %s matcher", matcherName)
			}
			cfg := got.Field(i)
			for j := range cfg.NumField() {
				name := cfg.Type().Field(j).Name
				if matcherName == "Java" && name == "ExternalSearchConfig" {
					// The CLI searches Maven Central only when asked, and vsec
					// never asks: a scan reads no network.
					if cfg.Field(j).FieldByName("SearchMavenUpstream").Bool() {
						t.Error("vsec searches Maven Central while matching")
					}
					continue
				}
				text, ok := want[name]
				if !ok {
					t.Errorf("%s.%s has no Grype CLI default", matcherName, name)
					continue
				}
				value, known := cliConstants[text]
				if !known {
					t.Errorf("%s.%s: the Grype CLI's default %s is new to this test", matcherName, name, text)
					continue
				}
				if v := cfg.Field(j).Interface(); !reflect.DeepEqual(v, value) {
					t.Errorf("%s.%s = %v, the Grype CLI's default is %v", matcherName, name, v, value)
				}
			}
		})
	}
	for name := range cli {
		if _, ok := got.Type().FieldByName(name); !ok && !slices.Contains(cliOnlyMatchSettings, name) {
			t.Errorf("the Grype CLI has a default for a %s matcher that vsec does not configure", name)
		}
	}
}

// cliMatchDefaults reads the Grype CLI's default match settings from
// defaultMatchConfig in cmd/grype/cli/options/match.go of the Grype module in
// use. Importing that package would add modules that only the CLI needs. It
// returns each matcher's settings as the source writes their values, such as
// Rpm → MissingEpochStrategy → MissingEpochStrategyAuto.
func cliMatchDefaults(t *testing.T) map[string]map[string]string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/anchore/grype").Output()
	if err != nil {
		t.Fatalf("find the Grype module: %v", err)
	}
	path := filepath.Join(strings.TrimSpace(string(out)), "cmd", "grype", "cli", "options", "match.go")
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
			funcs[fn.Name.Name] = fn
		}
	}
	e := defaultsReader{funcs: funcs, vars: map[string]map[string]string{}}
	defaults, err := e.returned("defaultMatchConfig")
	if err != nil {
		t.Fatalf("read the Grype CLI's match defaults in %s: %v", path, err)
	}
	return defaults
}

// defaultsReader evaluates the composite literals that the Grype CLI's
// default functions return.
type defaultsReader struct {
	funcs map[string]*ast.FuncDecl
	vars  map[string]map[string]string // local variables holding a literal
}

// returned reads the literal function name returns: matcher → settings.
func (r defaultsReader) returned(name string) (map[string]map[string]string, error) {
	lit, err := r.returnedLiteral(name)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			return nil, fmt.Errorf("%s: unkeyed field", name)
		}
		key := kv.Key.(*ast.Ident).Name
		if out[key], err = r.settings(kv.Value); err != nil {
			return nil, fmt.Errorf("%s.%s: %w", name, key, err)
		}
	}
	return out, nil
}

// returnedLiteral finds the composite literal a function returns, and records
// the literals its local variables hold.
func (r defaultsReader) returnedLiteral(name string) (*ast.CompositeLit, error) {
	fn, ok := r.funcs[name]
	if !ok {
		return nil, fmt.Errorf("no function %s", name)
	}
	for _, stmt := range fn.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if lit, ok := s.Rhs[0].(*ast.CompositeLit); ok {
				v, err := r.settings(lit)
				if err != nil {
					return nil, err
				}
				r.vars[s.Lhs[0].(*ast.Ident).Name] = v
			}
		case *ast.ReturnStmt:
			if lit, ok := s.Results[0].(*ast.CompositeLit); ok {
				return lit, nil
			}
		}
	}
	return nil, fmt.Errorf("%s returns no literal", name)
}

// settings reads one matcher's settings: a literal, possibly embedding
// another, a variable holding one, or a call of a function returning one.
func (r defaultsReader) settings(e ast.Expr) (map[string]string, error) {
	switch v := e.(type) {
	case *ast.Ident:
		if s, ok := r.vars[v.Name]; ok {
			return s, nil
		}
	case *ast.CallExpr:
		if fn, ok := v.Fun.(*ast.Ident); ok {
			lit, err := r.returnedLiteral(fn.Name)
			if err != nil {
				return nil, err
			}
			return r.settings(lit)
		}
	case *ast.CompositeLit:
		out := map[string]string{}
		for _, el := range v.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				return nil, fmt.Errorf("unkeyed field")
			}
			key := kv.Key.(*ast.Ident).Name
			switch val := kv.Value.(type) {
			case *ast.CompositeLit:
				embedded, err := r.settings(val)
				if err != nil {
					return nil, err
				}
				for k, s := range embedded {
					out[k] = s
				}
			case *ast.Ident:
				out[key] = val.Name
			case *ast.SelectorExpr:
				out[key] = val.Sel.Name
			default:
				return nil, fmt.Errorf("%s: unexpected value %T", key, val)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unexpected expression %T", e)
}
