package cmd

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/report"
	"github.com/jsnjack/vsec/internal/store"

	"github.com/spf13/cobra"
)

// Output formats of --format. Without it, findings are a table on a terminal
// and TSV otherwise.
const (
	formatHTML = "html"
	formatTSV  = "tsv"
	formatJSON = "json"
)

// outputFlags are the flags that choose the output: --format or --html for
// what stdout gets, and --output for the files written besides.
type outputFlags struct {
	format string
	html   bool
	files  []string
	failOn string
	// plan is set for the commands that make a fix plan, and so have JSON
	// and --fail-on fixable: a comparison has none, and --fail-on new.
	plan bool
}

func addOutputFlags(c *cobra.Command, o *outputFlags) {
	c.Flags().StringVar(&o.format, "format", "", "Output format: html (a page to open in a browser) or tsv; default: a table on a terminal, TSV otherwise")
	c.Flags().BoolVar(&o.html, "html", false, "The same as --format html")
	c.Flags().StringArrayVarP(&o.files, "output", "o", nil, "Also write the findings to `FILE`: FILE.html as the HTML page, FILE.tsv as TSV; repeatable")
}

// addPlanFlags adds the output flags of a command that makes a fix plan.
func addPlanFlags(c *cobra.Command, o *outputFlags) {
	addOutputFlags(c, o)
	o.plan = true
	c.Flags().Lookup("format").Usage = "Output format: json (the fix plan, for scripts and agents), html (a page to open in a browser) or tsv (every finding); default: a table on a terminal, TSV otherwise"
	c.Flags().Lookup("output").Usage = "Also write the findings to `FILE`: FILE.html as the HTML page, FILE.json as the fix plan, FILE.tsv as TSV; repeatable"
	c.Flags().StringVar(&o.failOn, "fail-on", "", "Exit with status 1 while a vulnerability is `fixable`, the only value, or a base image could not be read")
}

// The values of --fail-on: fixable for a scan or report, new for a
// comparison.
const (
	failOnFixable = "fixable"
	failOnNew     = "new"
)

// output is what the output flags chose: the format of stdout, and the files
// to write besides it.
type output struct {
	format string
	files  []outputFile
	// failOnFixable fails the command while something is fixable.
	failOnFixable bool
	// failOnNew fails a comparison when B added a vulnerability.
	failOnNew bool
}

// outputFile is a file of --output and the format its extension names.
type outputFile struct {
	path, format string
}

// formatNames are formats that vsec or Grype and Syft take, refused as
// --output names: grype -o json names a format, vsec -o a file.
var formatNames = map[string]bool{
	"html": true, "tsv": true, "table": true, "json": true, "csv": true, "sarif": true, "template": true,
	"cyclonedx": true, "cyclonedx-json": true, "cyclonedx-xml": true, "spdx": true, "spdx-json": true, "spdx-tag-value": true,
}

// resolve checks the output flags. It runs before anything is scanned, so a
// mistyped name or a missing directory does not cost a scan.
func (o outputFlags) resolve() (output, error) {
	format := o.format
	switch {
	case format == "", format == formatHTML, format == formatTSV, format == formatJSON && o.plan:
	case format == formatJSON:
		return output{}, errNoDiffPlan
	case o.plan:
		return output{}, fmt.Errorf("unknown --format %q: use json, html or tsv", format)
	default:
		return output{}, fmt.Errorf("unknown --format %q: use html or tsv", format)
	}
	if o.html {
		if format != "" && format != formatHTML {
			return output{}, fmt.Errorf("--html and --format %s name different formats: use one of them", format)
		}
		format = formatHTML
	}
	switch {
	case o.failOn == "", o.plan && o.failOn == failOnFixable, !o.plan && o.failOn == failOnNew:
	case o.plan:
		return output{}, fmt.Errorf("unknown --fail-on %q: use fixable", o.failOn)
	default:
		return output{}, fmt.Errorf("unknown --fail-on %q: use new", o.failOn)
	}
	out := output{format: format, failOnFixable: o.plan && o.failOn == failOnFixable, failOnNew: !o.plan && o.failOn == failOnNew}
	for _, name := range o.files {
		f, err := outputFileOf(name)
		if err != nil {
			return output{}, err
		}
		if f.format == formatJSON && !o.plan {
			return output{}, errNoDiffPlan
		}
		out.files = append(out.files, f)
	}
	return out, nil
}

// errNoDiffPlan refuses JSON for a comparison.
var errNoDiffPlan = errors.New("a comparison has no fix plan, so no JSON: use --format tsv, or vsec scan B --format json for what B can fix")

// outputFileOf checks a name of --output: its extension names its format and
// its directory exists.
func outputFileOf(name string) (outputFile, error) {
	lower := strings.ToLower(name)
	if prefix, _, ok := strings.Cut(lower, "="); formatNames[lower] || ok && formatNames[prefix] {
		return outputFile{}, fmt.Errorf("--output %q: --output takes a file name, such as report.html; --html or --format chooses the format of stdout", name)
	}
	f := outputFile{path: name}
	switch filepath.Ext(lower) {
	case ".html":
		f.format = formatHTML
	case ".tsv":
		f.format = formatTSV
	case ".json":
		f.format = formatJSON
	default:
		return outputFile{}, fmt.Errorf("--output %q: name the file .html for the HTML page, .json for the fix plan or .tsv for TSV", name)
	}
	if info, err := os.Stat(name); err == nil && info.IsDir() {
		return outputFile{}, fmt.Errorf("--output %q is a directory: name a file in it, such as %s", name, filepath.Join(name, "report.html"))
	}
	if info, err := os.Stat(filepath.Dir(name)); err != nil || !info.IsDir() {
		return outputFile{}, fmt.Errorf("--output %q: directory %s does not exist", name, filepath.Dir(name))
	}
	return f, nil
}

// wants reports whether stdout or a file of --output gets format.
func (o output) wants(format string) bool {
	if o.format == format {
		return true
	}
	for _, f := range o.files {
		if f.format == format {
			return true
		}
	}
	return false
}

// savedFile is a file of --output and why it could not be written, if it
// could not.
type savedFile struct {
	path string
	err  error
}

// saveFiles writes each file of --output with write, before the findings are
// printed. With tasks, as when the findings go to a pipe, each file is a task
// line above the result line; on a terminal listSaved names them after the
// findings, where the paths are easy to click.
func saveFiles(d *display.Display, files []outputFile, tasks bool, write func(format string, w io.Writer) error) []savedFile {
	saved := make([]savedFile, len(files))
	for i, f := range files {
		var task *display.Task
		if tasks {
			task = d.Task("output:"+f.path, f.path)
		}
		err := writeFile(f.path, 0o666, func(w io.Writer) error { return write(f.format, w) })
		saved[i] = savedFile{path: f.path, err: err}
		switch {
		case task == nil:
		case err != nil:
			task.Fail(err, "")
		default:
			task.Done("saved", "format", f.format)
		}
	}
	return saved
}

// allSaved reports whether every file of --output was written.
func allSaved(saved []savedFile) bool {
	for _, f := range saved {
		if f.err != nil {
			return false
		}
	}
	return true
}

// listSaved names the files of --output after the findings on a terminal: a
// link to each written file, and why the others were not written.
func listSaved(saved []savedFile) error {
	for _, f := range saved {
		if f.err != nil {
			writeStderr(display.Failed, f.path+" not saved: "+f.err.Error())
			continue
		}
		if _, err := fmt.Fprintf(stdout, "  Saved %s\n", fileLink(f.path)); err != nil {
			return err
		}
	}
	return nil
}

// unsavedText is added to the result line when a file of --output could not
// be written.
const unsavedText = "a file of --output could not be written"

// writeHTML writes the HTML report to stdout when stdout is redirected. On a
// terminal it saves the page in the cache directory, opens it in the browser
// and prints the result and where the page is.
func writeHTML(h report.Header, list []findings.Finding, page report.Page, name string, failed bool) error {
	if !display.Interactive(stdout) {
		return report.HTML(stdout, h, list, page)
	}
	path, err := savePage(name, func(w io.Writer) error { return report.HTML(w, h, list, page) })
	if err != nil {
		return err
	}
	shown, _ := report.FilterEcosystems(list, h.Ecosystems)
	c := report.Count(shown)
	mark, text := resultMark(c), resultText(c, h)
	if failed {
		mark, text = display.Failed, text+" · some parts could not be read; see the failed lines above"
	}
	writeStderr(mark, text)
	return showPage(path)
}

// savePage writes a page of the HTML report into the cache directory, named
// after what it reports on, and returns its path. A later page on the same
// target replaces it.
func savePage(name string, write func(io.Writer) error) (string, error) {
	dir, err := store.CacheDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create report directory: %w", err)
	}
	path := filepath.Join(dir, reportFileName(name))
	if err := writeFile(path, 0o600, write); err != nil {
		return "", fmt.Errorf("write HTML report: %w", err)
	}
	return path, nil
}

// writeFile writes a file through a temporary file in its directory, renamed
// into place when complete, so a failed or cancelled write keeps an earlier
// file whole: the shell's > empties it before vsec starts. A new file gets
// perm less the umask, and an existing one keeps its permissions, as with >.
// A symbolic link is followed, so the file it names is replaced.
func writeFile(path string, perm os.FileMode, write func(io.Writer) error) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	info, statErr := os.Stat(path)
	f, err := createTemp(filepath.Dir(path), "."+filepath.Base(path)+".", perm)
	if err != nil {
		return bareError(err)
	}
	werr := write(f)
	if werr == nil && statErr == nil {
		werr = f.Chmod(info.Mode().Perm())
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(f.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return bareError(werr)
	}
	return nil
}

// createTemp creates a new file in dir with a random name after prefix. Unlike
// os.CreateTemp, it creates the file with perm, less the umask.
func createTemp(dir, prefix string, perm os.FileMode) (*os.File, error) {
	for range 100 {
		f, err := os.OpenFile(filepath.Join(dir, prefix+rand.Text()[:10]+".tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
	return nil, fmt.Errorf("no free temporary name in %s", dir)
}

// bareError drops the path from a file error, which names the temporary file
// rather than the one being written: "permission denied".
func bareError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return err
}

// showPage opens a saved page in the browser and prints where it is.
func showPage(path string) error {
	where := "open it in a browser"
	if err := openBrowser(path); err == nil {
		where = "opened in the browser"
	}
	_, err := fmt.Fprintf(stdout, "  Report %s · %s\n", fileLink(path), where)
	return err
}

// fileLink names a file on stdout: a terminal link to it where stdout gets
// colours, the plain path otherwise.
func fileLink(path string) string {
	if !display.ColorFor(stdout) {
		return path
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	u := url.URL{Scheme: "file", Path: abs}
	return "\x1b]8;;" + u.String() + "\x1b\\" + path + "\x1b]8;;\x1b\\"
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// reportFileName names the page after what it reports on: shop v1.4.2 →
// shop-v1.4.2.html. A later report on the same target replaces it.
func reportFileName(name string) string {
	name = strings.Trim(unsafeName.ReplaceAllString(name, "-"), "-.")
	if name == "" {
		name = "report"
	}
	return name + ".html"
}

// openBrowser opens a file in the desktop's browser. Without a desktop, such as
// over SSH, it does nothing, so no text browser takes over the terminal.
var openBrowser = func(path string) error {
	name := "xdg-open"
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		return fmt.Errorf("no browser opener on %s", runtime.GOOS)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return fmt.Errorf("no desktop session")
		}
	}
	cmd := exec.Command(name, path) //nolint:gosec // a fixed opener and a path vsec wrote
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
