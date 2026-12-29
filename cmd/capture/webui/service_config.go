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
	"os"
	"path/filepath"
	"time"
)

const defaultIssueRetention = 30 * 24 * time.Hour

// ServiceConfig holds the service mode configuration
type ServiceConfig struct {
	DataDir               string
	PreloadDir            string
	MaxFileSize           int64
	MaxAnalysisHour       int
	SessionExpiry         int
	CleanupInterval       int
	MaxStorageBytes       int64 // Total size of visitor files, without preloaded captures; 0 = unlimited
	MaxIssueStorageBytes  int64 // Total size of issue reports, not part of MaxStorageBytes; 0 = unlimited
	MaxIssueReportsPerDay int   // Maximum number of issue reports per IP per day
	PreloadLargestN       int   // Load only the N largest files from pcaps folder (0 = all files)
	EnforceMaxSizePreload bool  // Enforce service max file size for preloaded pcaps

	// Limits for visitor analyses; 0 disables one. Preloaded captures are exempt.
	MaxActivePerVisitor int           // Queued or running analyses of one visitor
	MaxActiveAnalyses   int           // Queued or running analyses of all visitors
	AnalysisTimeout     time.Duration // Run time of capture decoding, and again of rule evaluation
	MaxExtractedBytes   int64         // Bytes of files extracted from one capture
	MaxExtractedFiles   int           // Number of files extracted from one capture

	IssueRetention time.Duration // Lifetime of reported captures; 0 uses the default
}

// DefaultServiceConfig returns the default service configuration
func DefaultServiceConfig() *ServiceConfig {
	return &ServiceConfig{
		DataDir:               getDefaultDataDir(),
		MaxFileSize:           100 * 1024 * 1024, // 100MB
		MaxAnalysisHour:       10,
		SessionExpiry:         60,                      // 60 minutes
		CleanupInterval:       10,                      // 10 minutes
		MaxStorageBytes:       10 * 1024 * 1024 * 1024, // 10GB
		MaxIssueStorageBytes:  2 * 1024 * 1024 * 1024,  // 2GB
		MaxIssueReportsPerDay: 5,                       // 5 issue reports per IP per day
		PreloadLargestN:       0,                       // 0 = load all files
		EnforceMaxSizePreload: true,                    // enforce max size by default for preloaded pcaps
		MaxActivePerVisitor:   5,
		MaxActiveAnalyses:     50,
		AnalysisTimeout:       30 * time.Minute,
		MaxExtractedBytes:     512 << 20,
		MaxExtractedFiles:     50000,
		IssueRetention:        defaultIssueRetention,
	}
}

// getDefaultDataDir returns the default data directory based on environment
func getDefaultDataDir() string {
	// Check if running in container (common indicator)
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "/data/netcap-service"
	}

	// For local development, use a directory in user's home
	homeDir, err := os.UserHomeDir()
	if err != nil {
		// Fallback to current directory
		return "./netcap-service-data"
	}

	return filepath.Join(homeDir, ".local", "share", "netcap-service")
}
