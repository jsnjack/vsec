package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/jsnjack/secscan/cmd"
	"github.com/jsnjack/secscan/internal/diagnostics"
)

func main() {
	if err := cmd.Execute(); err != nil {
		if !errors.Is(err, cmd.ErrReported) {
			if _, writeErr := fmt.Fprintln(os.Stderr, err); writeErr != nil {
				slog.Log(context.Background(), diagnostics.TraceLevel, "write command error", "error", writeErr)
			}
		}
		os.Exit(1)
	}
}
