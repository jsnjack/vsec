package cmd

import (
	"fmt"
	"io"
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
)

func addFormatFlag(c *cobra.Command, format *string) {
	c.Flags().StringVar(format, "format", "", "Output format: html (a page to open in a browser) or tsv; default: a table on a terminal, TSV otherwise")
}

func checkFormat(format string) error {
	switch format {
	case "", formatHTML, formatTSV:
		return nil
	}
	return fmt.Errorf("unknown --format %q: use html or tsv", format)
}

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
	mark, text := display.OK, resultText(c, h)
	switch {
	case failed:
		mark, text = display.Failed, text+" · some parts could not be read; see the failed lines above"
	case c.Open > 0:
		mark = display.Warning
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
	f, err := os.CreateTemp(dir, ".report-*.html")
	if err != nil {
		return "", fmt.Errorf("write HTML report: %w", err)
	}
	werr := write(f)
	if cerr := f.Close(); werr == nil && cerr != nil {
		werr = fmt.Errorf("write HTML report: %w", cerr)
	}
	if werr == nil {
		if err := os.Rename(f.Name(), path); err != nil {
			werr = fmt.Errorf("write HTML report: %w", err)
		}
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return "", werr
	}
	return path, nil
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
	u := url.URL{Scheme: "file", Path: path}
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
