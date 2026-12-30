// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

// Package engine provides the core engine for the varwof project.
package engine

import (
	"runtime/debug"
	"strings"
)

const defaultVersion = "0.3.0"

// Version is the package version.
//
// When built from a tagged git checkout it resolves from module build info
// (e.g. v0.3.0); otherwise it falls back to the compile-time default below.
// It can be overridden via -ldflags -X github.com/varwof/engine/engine.Version=x.y.z.
var Version = defaultVersion

// Commit is the short VCS revision the binary was built from.
// Populated automatically from module build info, or overridden via
// -ldflags -X github.com/varwof/engine/engine.Commit=<short-hash>.
var Commit = "unknown"

func init() {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if bi.Main.Version != "" && bi.Main.Version != "(devel)" && Version == defaultVersion {
		Version = strings.TrimPrefix(bi.Main.Version, "v")
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 7 && Commit == "unknown" {
			Commit = s.Value[:7]
			break
		}
	}
}
