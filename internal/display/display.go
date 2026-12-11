// Package display reports concurrent work as a live checklist on a terminal and as
// logfmt lines everywhere else, such as CI logs and pipes.
package display

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// Mark is the symbol in front of a finished line; each has one meaning everywhere.
type Mark string

// Marks shared by all commands, as in grm.
const (
	OK        Mark = "✓" // succeeded
	Failed    Mark = "✗" // failed
	Warning   Mark = "!" // warning that does not stop the command
	Cancelled Mark = "■" // cancelled
)

const (
	liveInterval  = 100 * time.Millisecond
	plainInterval = 30 * time.Second
	labelWidth    = 20
	barWidth      = 16
	defaultWidth  = 100
	maxLiveTasks  = 12
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

var spinner = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// Display draws the tasks of one command. Its methods are safe for concurrent use.
type Display struct {
	mu      sync.Mutex
	w       io.Writer
	live    bool
	color   bool
	width   func() int
	now     func() time.Time
	started time.Time
	running []*Task
	pending []string
	frame   int
	stats   func() string
	stop    chan struct{}
	done    chan struct{}
	closed  bool
	err     error
}

// Task is one line of work: a data source, an image, a product.
type Task struct {
	d        *Display
	id       string
	label    string
	started  time.Time
	status   string
	done     int
	total    int
	unit     string
	reported time.Time
	finished bool
}

// New returns a display that writes to w: a live checklist when w is a terminal and
// no CI variable is set, logfmt lines otherwise. NO_COLOR turns colours off.
func New(w io.Writer) *Display {
	live := isTerminal(w) && !inCI()
	return newDisplay(w, live, live && os.Getenv("NO_COLOR") == "", func() int { return terminalWidth(w) }, time.Now)
}

func newDisplay(w io.Writer, live, color bool, width func() int, now func() time.Time) *Display {
	d := &Display{w: w, live: live, color: color, width: width, now: now, started: now(), stop: make(chan struct{}), done: make(chan struct{})}
	interval := plainInterval
	if live {
		interval = liveInterval
	}
	go d.loop(interval)
	return d
}

// Live reports whether the display redraws in place.
func (d *Display) Live() bool { return d.live }

// Color reports whether the display uses colours.
func (d *Display) Color() bool { return d.color }

// Interactive reports whether w is a terminal a person reads: a terminal outside
// CI. Commands print tables to it, and TSV otherwise.
func Interactive(w io.Writer) bool { return isTerminal(w) && !inCI() }

// Width returns the column count of the terminal w writes to, or 100 when it
// cannot tell.
func Width(w io.Writer) int { return terminalWidth(w) }

// ColorFor reports whether output to w may use colours.
func ColorFor(w io.Writer) bool { return Interactive(w) && os.Getenv("NO_COLOR") == "" }

func isTerminal(w io.Writer) bool {
	f, ok := w.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(f.Fd()))
}

// inCI reports CI runners, which may give a terminal that only records the output.
func inCI() bool {
	for _, name := range []string{"CI", "WAKE_BUILD_ID", "GITHUB_ACTIONS"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

func (d *Display) loop(interval time.Duration) {
	defer close(d.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-ticker.C:
			d.mu.Lock()
			if d.live {
				d.render()
			} else {
				d.reportProgress()
			}
			d.mu.Unlock()
		}
	}
}

// Task starts a task. id names it in logfmt lines; label names it on a terminal.
func (d *Display) Task(id, label string) *Task {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := &Task{d: d, id: id, label: label, started: d.now()}
	t.reported = t.started
	d.running = append(d.running, t)
	return t
}

// SetStats sets the dim counter line drawn below the running tasks on a terminal.
func (d *Display) SetStats(stats func() string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats = stats
}

// Status sets the text a running task shows, such as "cataloguing".
func (t *Task) Status(text string) {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	t.status = text
}

// Progress sets how much of a counted task is done, shown as a bar on a terminal.
func (t *Task) Progress(done, total int, unit string) {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	t.done, t.total, t.unit = done, total, unit
}

// Done finishes the task. text is shown on a terminal; fields are logfmt key-value
// pairs for plain output, as in slog: "updates", 62, "cves", 37.
func (t *Task) Done(text string, fields ...any) {
	t.finish(OK, text, "", fields)
}

// Warn finishes the task with a warning that does not fail the command.
func (t *Task) Warn(text, fix string, fields ...any) {
	t.finish(Warning, text, fix, fields)
}

// Fail finishes the task with err and the command the user can run to fix it.
// A cancelled context shows as cancelled.
func (t *Task) Fail(err error, fix string, fields ...any) {
	if errors.Is(err, context.Canceled) {
		t.finish(Cancelled, "cancelled", "", fields)
		return
	}
	t.finish(Failed, err.Error(), fix, append([]any{"error", err.Error()}, fields...))
}

func (t *Task) finish(mark Mark, text, fix string, fields []any) {
	d := t.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.finished {
		return
	}
	t.finished = true
	for i, r := range d.running {
		if r == t {
			d.running = append(d.running[:i], d.running[i+1:]...)
			break
		}
	}
	elapsed := d.now().Sub(t.started)
	if !d.live {
		kv := []any{"task", t.id}
		// A warning says why only in its text; failures carry theirs as error=.
		if mark == Warning && text != "" {
			kv = append(kv, "msg", text)
		}
		kv = append(kv, fields...)
		if fix != "" {
			kv = append(kv, "fix", fix)
		}
		kv = append(kv, "duration", Duration(elapsed))
		d.writeLine(plainStatus(mark) + " " + Logfmt(kv...))
		return
	}
	d.pending = append(d.pending, d.finishedLine(mark, t.label, text, elapsed))
	if fix != "" {
		d.pending = append(d.pending, "      "+d.paint(ansiDim, "Fix: ")+fix)
	}
	d.render()
}

// Println prints a line above the running tasks, such as a section header.
func (d *Display) Println(line string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.live {
		d.writeLine(line)
		return
	}
	d.pending = append(d.pending, line)
	d.render()
}

// Warn prints a warning that belongs to no single task, with the command that
// fixes it: "! text" on a terminal, "warning msg=… fix=…" otherwise.
func (d *Display) Warn(text, fix string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.live {
		kv := []any{"msg", text}
		if fix != "" {
			kv = append(kv, "fix", fix)
		}
		d.writeLine("warning " + Logfmt(kv...))
		return
	}
	lines := []string{d.paint(ansiYellow, "  !") + " " + text}
	if fix != "" {
		lines = append(lines, "      "+d.paint(ansiDim, "Fix: ")+fix)
	}
	if d.closed {
		for _, l := range lines {
			d.writeLine(l)
		}
		return
	}
	d.pending = append(d.pending, lines...)
	d.render()
}

// Write prints diagnostics above the live frame so log lines and redraws do not mix.
func (d *Display) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.live || d.closed {
		return d.w.Write(p)
	}
	d.pending = append(d.pending, strings.TrimRight(string(p), "\n"))
	d.render()
	if d.err != nil {
		return 0, d.err
	}
	return len(p), nil
}

// Finish stops the display and prints the result line: text on a terminal, fields
// as "result=<status> key=value…" otherwise. It returns the first write error.
func (d *Display) Finish(mark Mark, text string, fields ...any) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return d.err
	}
	d.closed = true
	close(d.stop)
	d.mu.Unlock()
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.live {
		d.writeLine(Logfmt(append([]any{"result", plainStatus(mark)}, fields...)...))
		return d.err
	}
	code := ansiGreen + ansiBold
	switch mark {
	case Failed:
		code = ansiRed
	case Warning, Cancelled:
		code = ansiYellow
	}
	d.running = nil
	d.pending = append(d.pending, d.paint(code, "  "+string(mark)+" "+text))
	d.render()
	return d.err
}

// Close stops the display without a result line, for commands that print one
// themselves.
func (d *Display) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return d.err
	}
	d.closed = true
	close(d.stop)
	d.mu.Unlock()
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.live {
		d.running = nil
		d.render()
	}
	return d.err
}

func plainStatus(mark Mark) string {
	switch mark {
	case Failed:
		return "failed"
	case Warning:
		return "warning"
	case Cancelled:
		return "cancelled"
	default:
		return "ok"
	}
}

func (d *Display) writeLine(line string) {
	if d.err != nil {
		return
	}
	if _, err := io.WriteString(d.w, line+"\n"); err != nil {
		d.err = fmt.Errorf("write output: %w", err)
	}
}

// reportProgress prints one line per counted running task every plainInterval, so a
// long sync in CI shows that it is moving.
func (d *Display) reportProgress() {
	now := d.now()
	for _, t := range d.running {
		if now.Sub(t.reported) < plainInterval {
			continue
		}
		t.reported = now
		kv := []any{"task", t.id}
		if t.total > 0 {
			kv = append(kv, "done", t.done, "total", t.total, "unit", t.unit)
		}
		if t.status != "" {
			kv = append(kv, "status", t.status)
		}
		kv = append(kv, "elapsed", Duration(now.Sub(t.started)))
		d.writeLine("progress " + Logfmt(kv...))
	}
}

// render redraws the frame: pending fixed lines first, then the running tasks and
// the stats line. Callers hold d.mu.
func (d *Display) render() {
	if d.err != nil {
		return
	}
	now := d.now()
	width := d.width() - 1
	var b strings.Builder
	if d.frame > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", d.frame)
	}
	b.WriteString("\r\x1b[J")
	for _, line := range d.pending {
		b.WriteString(line + "\n")
	}
	d.pending = nil
	lines := d.frameLines(now, width)
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
	d.frame = len(lines)
	if _, err := io.WriteString(d.w, b.String()); err != nil {
		d.err = fmt.Errorf("write progress: %w", err)
	}
}

func (d *Display) frameLines(now time.Time, width int) []string {
	if len(d.running) == 0 {
		return nil
	}
	frame := string(spinner[int(now.Sub(d.started)/liveInterval)%len(spinner)])
	var lines []string
	shown := d.running
	if len(shown) > maxLiveTasks {
		shown = shown[:maxLiveTasks]
	}
	for _, t := range shown {
		lines = append(lines, d.runningLine(t, frame, now, width))
	}
	if extra := len(d.running) - len(shown); extra > 0 {
		lines = append(lines, d.paint(ansiDim, fmt.Sprintf("    … %d more running", extra)))
	}
	stats := ""
	if d.stats != nil {
		stats = d.stats() + " · "
	}
	lines = append(lines, d.paint(ansiDim, fit("    "+stats+Duration(now.Sub(d.started)), width)))
	return lines
}

func (d *Display) runningLine(t *Task, frame string, now time.Time, width int) string {
	var metrics []string
	bar := ""
	if t.total > 0 {
		done := min(t.done, t.total)
		filled := done * barWidth / t.total
		bar = strings.Repeat("━", filled) + strings.Repeat("─", barWidth-filled)
		metrics = append(metrics, bar, fmt.Sprintf("%3d%%", done*100/t.total), Count(done)+"/"+Count(t.total)+" "+t.unit)
		if seconds := now.Sub(t.started).Seconds(); seconds >= 1 && done > 0 {
			rate := float64(done) / seconds
			metrics = append(metrics, fmt.Sprintf("%.1f/s", rate))
			if done < t.total {
				metrics = append(metrics, "ETA "+Duration(time.Duration(float64(t.total-done)/rate*float64(time.Second))))
			}
		}
	}
	if t.status != "" {
		metrics = append(metrics, t.status)
	}
	tail := strings.Join(metrics, " · ")
	if bar != "" {
		tail = strings.Replace(tail, bar+" · ", bar+"  ", 1)
	}
	label := t.label
	room := width - 4 - 2 - utf8.RuneCountInString(tail)
	if room < labelWidth {
		label = fit(label, max(room, 8))
	}
	line := "  " + frame + " " + pad(label, labelWidth) + "  " + tail
	line = fit(line, width)
	if !d.color {
		return line
	}
	line = strings.Replace(line, frame, d.paint(ansiCyan, frame), 1)
	if bar != "" && strings.Contains(line, bar) {
		filled := strings.Count(bar, "━")
		line = strings.Replace(line, bar, d.paint(ansiCyan, strings.Repeat("━", filled))+d.paint(ansiDim, strings.Repeat("─", barWidth-filled)), 1)
	}
	return line
}

func (d *Display) finishedLine(mark Mark, label, text string, elapsed time.Duration) string {
	code := ansiGreen
	switch mark {
	case Failed:
		code = ansiRed
	case Warning, Cancelled:
		code = ansiYellow
	}
	width := d.width() - 1
	took := Duration(elapsed)
	room := width - 4 - labelWidth - 2 - 2 - len(took)
	body := pad(fit(text, max(room, 10)), max(room, 10))
	return d.paint(code, "  "+string(mark)) + " " + pad(label, labelWidth) + "  " + body + "  " + d.paint(ansiDim, took)
}

func (d *Display) paint(code, s string) string {
	if !d.color || s == "" {
		return s
	}
	return code + s + ansiReset
}

// pad fits s to exactly n columns.
func pad(s string, n int) string {
	s = fit(s, n)
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// fit cuts s short with an ellipsis so it never wraps past n columns.
func fit(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n-1]) + "…"
}

// Duration formats d as 0.4s, 13s or 1m12s.
func Duration(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	default:
		return d.Round(time.Second).String()
	}
}

// Plural formats a count with its noun, given in the plural, made singular for
// one: Plural(1, "images") is "1 image", Plural(4812, "inventories") "4,812 inventories".
func Plural(n int, plural string) string {
	if n != 1 {
		return Count(n) + " " + plural
	}
	if stem, ok := strings.CutSuffix(plural, "ies"); ok {
		return "1 " + stem + "y"
	}
	return "1 " + strings.TrimSuffix(plural, "s")
}

// Count groups thousands: 4812 → 4,812.
func Count(n int) string {
	if n < 0 {
		return "-" + Count(-n)
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Logfmt formats key-value pairs as key=value, quoting values that need it.
// A trailing key without a value is dropped.
func Logfmt(kv ...any) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, fmt.Sprint(kv[i])+"="+logfmtValue(kv[i+1]))
	}
	return strings.Join(parts, " ")
}

func logfmtValue(v any) string {
	var s string
	switch v := v.(type) {
	case time.Time:
		s = v.UTC().Format(time.RFC3339)
	case time.Duration:
		s = Duration(v)
	case []string:
		sorted := append([]string(nil), v...)
		sort.Strings(sorted)
		s = strings.Join(sorted, ",")
	default:
		s = fmt.Sprint(v)
	}
	if s == "" || strings.ContainsAny(s, " =\"\\\n\t") {
		return strconv.Quote(s)
	}
	return s
}
