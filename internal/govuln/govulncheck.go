package govuln

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/vuln/scan"

	"github.com/jsnjack/vsec/internal/diagnostics"
	"github.com/jsnjack/vsec/internal/findings"
)

// scan.Command keeps no state between calls: each run parses its own flag set
// and opens its own database client, and source mode passes -C to go/packages
// instead of changing the working directory. So calls run concurrently;
// TestConcurrentScans checks this under the race detector.

// run executes govulncheck in-process with args and returns its standard output.
func run(ctx context.Context, env []string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := scan.Command(ctx, args...)
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = env
	slog.Log(ctx, diagnostics.TraceLevel, "govulncheck", "args", args)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start govulncheck: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("govulncheck %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("govulncheck %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// Extract writes govulncheck's extract of a Go binary to w: the build info and the
// symbol table, a few hundred kilobytes, enough to scan the binary again later
// without keeping it. binary may also be an earlier extract. The Go version in
// the extract is normalised (see NormalizeGoVersion).
func Extract(ctx context.Context, binary string, w io.Writer) error {
	out, err := run(ctx, nil, "-mode=extract", binary)
	if err != nil {
		return fmt.Errorf("extract %s: %w", binary, err)
	}
	blob, err := normalizeExtract(out)
	if err != nil {
		return fmt.Errorf("extract %s: %w", binary, err)
	}
	if _, err := w.Write(blob); err != nil {
		return fmt.Errorf("write extract of %s: %w", binary, err)
	}
	return nil
}

// ScanBinary scans a Go binary or an extract against the database in dbDir and
// returns one finding per vulnerability and module version. Findings whose
// vulnerable code is not linked are kept with ReachNotPresent.
func ScanBinary(ctx context.Context, dbDir, path string) ([]findings.Finding, error) {
	// Scan a normalised extract rather than the file itself, so that a toolchain
	// with a vendor suffix in its version still gets its standard library checked.
	tmp, err := os.CreateTemp("", "vsec-extract-*.json")
	if err != nil {
		return nil, fmt.Errorf("create extract file: %w", err)
	}
	defer removeFile(tmp.Name())
	if err := Extract(ctx, path, tmp); err != nil {
		closeFile(tmp)
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("write extract file: %w", err)
	}
	db, err := dbURL(dbDir)
	if err != nil {
		return nil, err
	}
	out, err := run(ctx, nil, "-mode=binary", "-format=json", "-db="+db, tmp.Name())
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return Parse(bytes.NewReader(out))
}

// ScanSource scans the Go module in moduleDir in source mode, which follows calls
// from the module's packages. It runs the go command and may download modules.
//
// It checks the module without a go.work above it (GOWORK=off), with the
// versions its go.mod requires, which are the versions the inventory lists.
// In a workspace Go builds every module with the highest version any of them
// requires, so govulncheck checked versions the inventory does not list and
// said nothing about those it does.
func ScanSource(ctx context.Context, dbDir, moduleDir string) ([]findings.Finding, error) {
	db, err := dbURL(dbDir)
	if err != nil {
		return nil, err
	}
	// The go command takes the last of duplicate variables.
	env := append(os.Environ(), "GOWORK=off")
	if v, err := goVersion(ctx, moduleDir); err != nil {
		slog.Debug("read go version", "dir", moduleDir, "error", err)
	} else if norm := NormalizeGoVersion(v); norm != v {
		// govulncheck reads GOVERSION from the environment before asking the go command.
		env = append(env, "GOVERSION="+norm)
	}
	out, err := run(ctx, env, "-C", moduleDir, "-format=json", "-db="+db, "./...")
	if err != nil {
		if work := goWork(ctx, moduleDir); work != "" {
			return nil, fmt.Errorf("scan module %s without %s, with the versions its go.mod requires: %w", moduleDir, work, err)
		}
		return nil, fmt.Errorf("scan module %s: %w", moduleDir, err)
	}
	return Parse(bytes.NewReader(out))
}

// goWork returns the go.work file the go command would use in dir, or "" when
// there is none or it cannot tell.
func goWork(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "go", "env", "GOWORK")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	if work := strings.TrimSpace(string(out)); work != "off" {
		return work
	}
	return ""
}

func goVersion(ctx context.Context, dir string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go env GOVERSION: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func dbURL(dbDir string) (string, error) {
	abs, err := filepath.Abs(dbDir)
	if err != nil {
		return "", fmt.Errorf("resolve database directory %s: %w", dbDir, err)
	}
	if _, err := os.Stat(filepath.Join(abs, "index", "db.json")); err != nil {
		return "", fmt.Errorf("open vulnerability database %s: %w", abs, err)
	}
	return "file://" + filepath.ToSlash(abs), nil
}

// goTag matches the release part of a Go version: go1.27.4, go1.28rc1.
var goTag = regexp.MustCompile(`^go\d+\.\d+(?:\.\d+)?(?:(?:beta|rc|-pre)\d+)?`)

// NormalizeGoVersion cuts a toolchain version down to its Go release, for example
// Fedora's go1.27.4-X:nodwarf5 to go1.27.4. govulncheck turns a version it cannot
// parse into an empty standard library version and then reports no standard
// library vulnerabilities at all. Versions it cannot shorten are returned as is.
func NormalizeGoVersion(v string) string {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return v
	}
	if m := goTag.FindString(fields[0]); m != "" {
		return m
	}
	return v
}

// normalizeExtract rewrites the Go version in an extract blob: a header line and a
// body line, each one JSON value. Every other field is kept as is.
func normalizeExtract(blob []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(blob))
	var header json.RawMessage
	if err := dec.Decode(&header); err != nil {
		return nil, fmt.Errorf("read extract header: %w", err)
	}
	var body map[string]json.RawMessage
	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("read extract body: %w", err)
	}
	if raw, ok := body["goVersion"]; ok {
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("read extract Go version: %w", err)
		}
		if norm := NormalizeGoVersion(v); norm != v {
			enc, err := json.Marshal(norm)
			if err != nil {
				return nil, fmt.Errorf("encode Go version: %w", err)
			}
			body["goVersion"] = enc
			slog.Debug("normalised Go version", "from", v, "to", norm)
		}
	}
	var out bytes.Buffer
	w := bufio.NewWriter(&out)
	enc := json.NewEncoder(w)
	if err := enc.Encode(header); err != nil {
		return nil, fmt.Errorf("write extract header: %w", err)
	}
	if err := enc.Encode(body); err != nil {
		return nil, fmt.Errorf("write extract body: %w", err)
	}
	if err := w.Flush(); err != nil {
		return nil, fmt.Errorf("write extract: %w", err)
	}
	if dec.More() {
		return nil, errors.New("extract has more than a header and a body")
	}
	return out.Bytes(), nil
}
