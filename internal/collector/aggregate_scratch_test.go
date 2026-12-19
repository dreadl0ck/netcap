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

package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAggregateScratchDirectoryDefaultsToTemp(t *testing.T) {
	got, err := aggregateScratchDirectory("")
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Abs(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("scratch dir %q, want %q", got, want)
	}
}

func TestAggregateScratchFilesStayOffOutputDirectory(t *testing.T) {
	for _, mode := range []struct {
		name      string
		configure func(*testing.T, *Config) string
	}{
		{name: "temp-default", configure: func(t *testing.T, cfg *Config) string {
			scratch := t.TempDir()
			t.Setenv("TMPDIR", scratch)
			return scratch
		}},
		{name: "explicit-dir", configure: func(t *testing.T, cfg *Config) string {
			scratch := t.TempDir()
			cfg.DecoderConfig.AggregateScratchDir = scratch
			return scratch
		}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			out := t.TempDir()
			cfg := ultimateCaptureConfig(out, 1, 0)
			cfg.DecoderConfig.MaxAggregateStateBytes = 1024
			scratch := mode.configure(t, &cfg)
			c := New(cfg)
			if err := c.Init(); err != nil {
				t.Fatal(err)
			}
			if files, err := filepath.Glob(filepath.Join(out, ".netcap-aggregate-*")); err != nil || len(files) != 0 {
				c.Stop()
				t.Fatalf("scratch files in output directory: %v %v", files, err)
			}
			files, err := filepath.Glob(filepath.Join(scratch, ".netcap-aggregate-*"))
			if err != nil || len(files) == 0 {
				c.Stop()
				t.Fatalf("scratch files missing from %s: %v %v", scratch, files, err)
			}
			c.Stop()
			if leftover, err := filepath.Glob(filepath.Join(scratch, ".netcap-aggregate-*")); err != nil || len(leftover) != 0 {
				t.Fatalf("scratch remained after stop: %v %v", leftover, err)
			}
		})
	}
}
