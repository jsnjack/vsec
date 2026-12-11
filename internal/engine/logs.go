package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sort"

	"github.com/anchore/go-logger"
	"github.com/anchore/grype/grype"
	"github.com/anchore/stereoscope"
	"github.com/anchore/syft/syft"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

func init() {
	syft.SetLogger(libraryLogger{fields: []any{"lib", "syft"}})
	grype.SetLogger(libraryLogger{fields: []any{"lib", "grype"}})
	stereoscope.SetLogger(libraryLogger{fields: []any{"lib", "stereoscope"}})
}

// libraryLogger passes the log messages of Syft, Grype and stereoscope to
// the slog logger that is the default when each is logged, so --debug and
// --trace apply to them as they do to vsec's own. Their errors and warnings
// show with --debug: the libraries return the errors that stop them, and warn
// of much that vsec handles itself. Everything else goes to the trace log.
type libraryLogger struct {
	fields []any // as the libraries give them: key-value pairs and logger.Fields maps
}

var _ logger.Logger = libraryLogger{}

// libraryWarnLevel is the level of the libraries' errors and warnings.
const libraryWarnLevel = slog.LevelDebug

func (l libraryLogger) log(level slog.Level, msg func() string) {
	ctx := context.Background()
	lg := slog.Default()
	if !lg.Enabled(ctx, level) {
		return
	}
	lg.Log(ctx, level, msg(), attrs(l.fields)...)
}

// attrs turns the libraries' fields into slog's key-value pairs.
func attrs(fields []any) []any {
	out := make([]any, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		if m, ok := fields[i].(logger.Fields); ok {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				out = append(out, slog.Any(k, m[k]))
			}
			continue
		}
		if i+1 < len(fields) {
			out = append(out, slog.Any(fmt.Sprint(fields[i]), fields[i+1]))
			i++
			continue
		}
		out = append(out, fields[i])
	}
	return out
}

func (l libraryLogger) with(fields []any) libraryLogger {
	return libraryLogger{fields: append(append([]any(nil), l.fields...), fields...)}
}

// WithFields implements logger.FieldLogger.
func (l libraryLogger) WithFields(fields ...any) logger.MessageLogger { return l.with(fields) }

// Nested implements logger.NestedLogger.
func (l libraryLogger) Nested(fields ...any) logger.Logger { return l.with(fields) }

// Errorf implements logger.ErrorMessageLogger.
func (l libraryLogger) Errorf(format string, args ...any) {
	l.log(libraryWarnLevel, func() string { return fmt.Sprintf(format, args...) })
}

// Error implements logger.ErrorMessageLogger.
func (l libraryLogger) Error(args ...any) {
	l.log(libraryWarnLevel, func() string { return fmt.Sprint(args...) })
}

// Warnf implements logger.WarnMessageLogger.
func (l libraryLogger) Warnf(format string, args ...any) {
	l.log(libraryWarnLevel, func() string { return fmt.Sprintf(format, args...) })
}

// Warn implements logger.WarnMessageLogger.
func (l libraryLogger) Warn(args ...any) {
	l.log(libraryWarnLevel, func() string { return fmt.Sprint(args...) })
}

// Infof implements logger.InfoMessageLogger.
func (l libraryLogger) Infof(format string, args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprintf(format, args...) })
}

// Info implements logger.InfoMessageLogger.
func (l libraryLogger) Info(args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprint(args...) })
}

// Debugf implements logger.DebugMessageLogger.
func (l libraryLogger) Debugf(format string, args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprintf(format, args...) })
}

// Debug implements logger.DebugMessageLogger.
func (l libraryLogger) Debug(args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprint(args...) })
}

// Tracef implements logger.TraceMessageLogger.
func (l libraryLogger) Tracef(format string, args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprintf(format, args...) })
}

// Trace implements logger.TraceMessageLogger.
func (l libraryLogger) Trace(args ...any) {
	l.log(diagnostics.TraceLevel, func() string { return fmt.Sprint(args...) })
}
