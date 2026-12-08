//go:build !unix

package display

import "io"

func terminalWidth(io.Writer) int { return defaultWidth }
