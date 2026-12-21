// Package ui embeds the MPLink web interface assets into the binary.
package ui

import "embed"

// FS holds the embedded SPA assets.
//
//go:embed index.html
var FS embed.FS
