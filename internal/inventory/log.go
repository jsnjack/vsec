package inventory

import (
	"context"
	"log/slog"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

func traceErr(msg string, err error) {
	slog.Log(context.Background(), diagnostics.TraceLevel, msg, "error", err)
}
