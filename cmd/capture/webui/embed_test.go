//go:build !appstore

/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package webui

import (
	"io/fs"
	"path/filepath"
	"testing"
)

func requireFrontendBuild(t *testing.T) {
	t.Helper()
	entries, err := fs.ReadDir(EmbeddedAssets, "frontend/dist")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 1 && entries[0].Name() == "MODULE_PLACEHOLDER.txt" {
		t.Skip("frontend is not built; run pnpm build in frontend to verify the embedded bundle")
	}
}

func TestEmbedDirective(t *testing.T) {
	requireFrontendBuild(t)
	entries, err := fs.ReadDir(EmbeddedAssets, ".")
	if err != nil {
		t.Fatalf("Failed to read embedded root: %v", err)
	}

	t.Log("Root embedded directories:")
	for _, entry := range entries {
		t.Logf("  - %s (isDir: %v)", entry.Name(), entry.IsDir())
	}

	// Check if frontend/dist exists
	fsSub, err := fs.Sub(EmbeddedAssets, "frontend/dist")
	if err != nil {
		t.Fatalf("frontend/dist not embedded: %v", err)
	}

	// Check if static directory exists
	entries, err = fs.ReadDir(fsSub, "static")
	if err != nil {
		t.Fatalf("static directory not found in embedded assets: %v", err)
	}

	t.Log("\nDirectories in frontend/dist/static:")
	for _, entry := range entries {
		if entry.IsDir() {
			t.Logf("  - %s/", entry.Name())

			// If it's echarts, list its contents
			if entry.Name() == "echarts" {
				subEntries, subErr := fs.ReadDir(fsSub, filepath.Join("static", entry.Name()))
				if subErr == nil {
					for _, sub := range subEntries {
						if sub.IsDir() {
							t.Logf("    - %s/", sub.Name())
						} else {
							t.Logf("    - %s", sub.Name())
						}
					}
				}
			}
		}
	}
}
