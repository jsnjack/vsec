package messages

import (
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// Every text in the source is in messages.golden, by file: those of the Go
// code, of the page's script and of the page itself.
func TestSourceTexts(t *testing.T) {
	root := filepath.Join("..", "..")
	var lines []string
	add := func(path string, texts []string) {
		var keep []string
		for _, s := range texts {
			if s = strings.Join(strings.Fields(s), " "); isProse(s) && !slices.Contains(keep, s) {
				keep = append(keep, s)
			}
		}
		if len(keep) > 0 {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(append(lines, "--- "+filepath.ToSlash(rel)), append(keep, "")...)
		}
	}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if n := d.Name(); n == "testdata" || n == "messages" || n == "enginetest" || n == "govulntest" {
					return filepath.SkipDir
				}
				return nil
			}
			// The cwe files hold MITRE's names, and unknowns.go Syft's messages.
			if strings.HasSuffix(path, "_test.go") || strings.HasPrefix(d.Name(), "cwe") || d.Name() == "unknowns.go" {
				return nil
			}
			var texts []string
			switch filepath.Ext(path) {
			case ".go":
				f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
				if err != nil {
					return err
				}
				texts = goTexts(f)
			case ".js", ".html":
				data, err := os.ReadFile(path) // #nosec G304 G122 -- the repository's own source
				if err != nil {
					return err
				}
				if texts = jsTexts(string(data)); filepath.Ext(path) == ".html" {
					texts = htmlTexts(string(data))
				}
			}
			add(path, texts)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	Golden(t, Source, lines)
}

var (
	notText = regexp.MustCompile(`^(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|PRAGMA|ATTACH|DETACH|WITH|REPLACE|FROM|WHERE|AND|ORDER|ON CONFLICT|BEGIN|VACUUM|TEXT|INTEGER)\b[^a-z]|^\(?SELECT\b`)
	verb    = regexp.MustCompile(`%[-+# 0-9.*\[\]]*[a-zA-Z]`)
)

// isProse reports whether s reads as text: three words or more, and no SQL.
func isProse(s string) bool {
	words := 0
	for w := range strings.FieldsSeq(verb.ReplaceAllString(s, "")) {
		if strings.ContainsFunc(w, unicode.IsLetter) && !strings.ContainsAny(w, "={}<>_") {
			words++
		}
	}
	return words >= 3 && !notText.MatchString(s)
}

// goTexts returns the texts of a Go file, those added up in one expression as
// one text with … for the values between them. It leaves out what only the
// debug log shows, struct tags, and errors that only say what failed before
// the cause (": %w").
func goTexts(f *ast.File) []string {
	var out []string
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.Field:
			if n.Type != nil {
				ast.Inspect(n.Type, visit)
			}
			return false
		case *ast.CallExpr:
			if s, ok := n.Fun.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && (x.Name == "slog" || x.Name == "regexp") {
					return false
				}
			}
		case *ast.BinaryExpr:
			if n.Op != token.ADD {
				return true
			}
			var text strings.Builder
			literal := false
			for _, part := range addends(n) {
				if s, ok := literalOf(part); ok {
					text.WriteString(s)
					literal = true
					continue
				}
				text.WriteString("…")
				ast.Inspect(part, visit)
			}
			if literal {
				out = append(out, text.String())
			}
			return false
		case *ast.BasicLit:
			if s, ok := literalOf(n); ok {
				out = append(out, s)
			}
		}
		return true
	}
	ast.Inspect(f, visit)
	return slices.DeleteFunc(out, func(s string) bool { return strings.HasSuffix(s, ": %w") })
}

func addends(e ast.Expr) []ast.Expr {
	if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return append(addends(b.X), addends(b.Y)...)
	}
	return []ast.Expr{e}
}

func literalOf(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(l.Value)
	return s, err == nil
}

// jsToken is a string of a script, or one character of its code.
type jsToken struct {
	text   string
	isText bool
}

var templateValue = regexp.MustCompile(`\$\{[^}]*\}`)

// jsTokens splits a script into its strings and the rest, without comments,
// regular expressions and spaces.
func jsTokens(src string) []jsToken {
	var out []jsToken
	last := byte('(')
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == ' ' || c == '\n' || c == '\t' || c == '\r':
			continue
		case strings.HasPrefix(src[i:], "//"):
			i += strings.IndexByte(src[i:]+"\n", '\n')
			continue
		case strings.HasPrefix(src[i:], "/*"):
			i += strings.Index(src[i:]+"*/", "*/") + 1
			continue
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				}
			}
			raw := src[i+1 : min(j, len(src))]
			if c == '`' {
				raw = templateValue.ReplaceAllString(raw, "…")
			}
			if s, err := strconv.Unquote(`"` + strings.ReplaceAll(strings.ReplaceAll(raw, `\'`, `'`), "\n", " ") + `"`); err == nil {
				raw = s
			}
			out = append(out, jsToken{raw, true})
			i = j
		case c == '/' && strings.IndexByte("(,=:[!&|?{};>", last) >= 0:
			class := false
			for i++; i < len(src) && (src[i] != '/' || class); i++ {
				switch src[i] {
				case '\\':
					i++
				case '[':
					class = true
				case ']':
					class = false
				}
			}
			out = append(out, jsToken{"r", false})
		default:
			out = append(out, jsToken{string(c), false})
		}
		last = c
	}
	return out
}

// jsTexts returns the texts of a script, those added up as one, as goTexts
// does.
func jsTexts(src string) []string {
	return jsTextsOf(jsTokens(src))
}

func jsTextsOf(tokens []jsToken) []string {
	var out []string
	is := func(i int, s string) bool {
		return i >= 0 && i < len(tokens) && !tokens[i].isText && tokens[i].text == s
	}
	for i := 0; i < len(tokens); i++ {
		if !tokens[i].isText {
			continue
		}
		text := tokens[i].text
		if is(i-1, "+") {
			text = "…" + text
		}
		for is(i+1, "+") {
			start := i + 2
			if start < len(tokens) && tokens[start].isText {
				text += tokens[start].text
				i = start
				continue
			}
			end, depth := start, 0
			for ; end < len(tokens); end++ {
				if t := tokens[end]; !t.isText {
					if depth == 0 && strings.Contains("+,;)}]?:", t.text) {
						break
					}
					if strings.Contains("([{", t.text) {
						depth++
					} else if strings.Contains(")]}", t.text) {
						depth--
					}
				}
			}
			text += "…"
			out = append(out, jsTextsOf(tokens[start:end])...)
			i = end - 1
		}
		out = append(out, text)
	}
	return out
}

var (
	hiddenHTML = regexp.MustCompile(`(?s)<(script|style)\b.*?</(script|style)>|<!--.*?-->|\{\{.*?\}\}`)
	inlineHTML = regexp.MustCompile(`</?(b|code|a|i|em|strong|span|kbd)\b[^>]*>`)
	attribute  = regexp.MustCompile(`\b(?:title|placeholder|aria-label|content)="([^"]+)"`)
	between    = regexp.MustCompile(`>([^<>]+)<`)
)

func htmlTexts(src string) []string {
	src = hiddenHTML.ReplaceAllString(src, "")
	var out []string
	for _, m := range attribute.FindAllStringSubmatch(src, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	for _, m := range between.FindAllStringSubmatch(inlineHTML.ReplaceAllString(src, ""), -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

// The texts keep what is added up together, and nothing of the code.
func TestTexts(t *testing.T) {
	js := `// a comment "not a text here"
const r = /"[/"]/; x(id + " may affect " + plural(n, "one image here", y) + ", but not " + 'all of it', "a second text here"); t(q ? "yes it does so" : "no it does not");`
	want := []string{"one image here", "… may affect …, but not all of it", "a second text here", "yes it does so", "no it does not"}
	if got := jsTexts(js); !slices.Equal(got, want) {
		t.Errorf("script texts %q\nwant %q", got, want)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+
		`var a = "it affects " + f("two images here") + " of them"; var b = fmt.Errorf("read the file: %w", err); var c = g("one plain text")`, 0)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"two images here", "it affects … of them", "one plain text"}
	if got := goTexts(f); !slices.Equal(got, want) {
		t.Errorf("Go texts %q\nwant %q", got, want)
	}
	if p := Unclear("Fedora 45 updates: none fixes it; someone names it"); p != "none fixes" {
		t.Errorf("unclear phrase %q", p)
	}
}
