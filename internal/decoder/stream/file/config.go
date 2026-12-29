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

package file

import (
	"fmt"
	"os"
	"slices"
	"sync"

	"gopkg.in/yaml.v2"
)

// Config represents the file extraction configuration
type Config struct {
	FileExtraction FileExtractionConfig `yaml:"file_extraction"`
}

// FileExtractionConfig contains all settings for file extraction
type FileExtractionConfig struct {
	Enabled         bool                  `yaml:"enabled"`
	Protocols       ProtocolsConfig       `yaml:"protocols"`
	SizeLimits      SizeLimitsConfig      `yaml:"size_limits"`
	HashAlgorithms  HashAlgorithmsConfig  `yaml:"hash_algorithms"`
	MimeTypes       MimeTypesConfig       `yaml:"mime_types"`
	Storage         StorageConfig         `yaml:"storage"`
	IncompleteFiles IncompleteFilesConfig `yaml:"incomplete_files"`
	Reassembly      ReassemblyConfig      `yaml:"reassembly"`
	Advanced        AdvancedConfig        `yaml:"advanced"`
}

// ProtocolsConfig defines which protocols have file extraction enabled
type ProtocolsConfig struct {
	HTTP bool `yaml:"http"`
	FTP  bool `yaml:"ftp"`
	SMTP bool `yaml:"smtp"`
	POP3 bool `yaml:"pop3"`
	IMAP bool `yaml:"imap"`
	SMB  bool `yaml:"smb"`
	IRC  bool `yaml:"irc"`
}

// SizeLimitsConfig defines size limits for file extraction
type SizeLimitsConfig struct {
	MaxFileSize         int64 `yaml:"max_file_size"`
	IncludeMissingBytes bool  `yaml:"include_missing_bytes"`
	MaxFilesPerSession  int   `yaml:"max_files_per_session"`
	MaxTotalBytes       int64 `yaml:"max_total_bytes,omitempty"` // stored bytes per capture; 0 = unlimited
	MaxInflightBytes    int64 `yaml:"max_inflight_bytes"`
	MaxScratchBytes     int64 `yaml:"max_scratch_bytes"`
}

// HashAlgorithmsConfig defines which hash algorithms to compute
type HashAlgorithmsConfig struct {
	MD5    bool `yaml:"md5"`
	SHA1   bool `yaml:"sha1"`
	SHA256 bool `yaml:"sha256"`
}

// MimeTypesConfig defines MIME type filtering
type MimeTypesConfig struct {
	Whitelist []string `yaml:"whitelist"`
	Blacklist []string `yaml:"blacklist"`
}

// StorageConfig defines how extracted files are organized
type StorageConfig struct {
	OrganizeByMime      bool `yaml:"organize_by_mime"`
	OrganizeByProtocol  bool `yaml:"organize_by_protocol"`
	OrganizeByDate      bool `yaml:"organize_by_date"`
	CompressStoredFiles bool `yaml:"compress_stored_files"`
	IncludeConnectionID bool `yaml:"include_connection_id"`
}

// IncompleteFilesConfig defines handling of incomplete files
type IncompleteFilesConfig struct {
	WriteIncomplete  bool   `yaml:"write_incomplete"`
	IncompletePrefix string `yaml:"incomplete_prefix"`
}

// ReassemblyConfig defines file reassembly settings
type ReassemblyConfig struct {
	Enabled          bool  `yaml:"enabled"`
	AllowSparseFiles bool  `yaml:"allow_sparse_files"`
	MaxBufferSize    int64 `yaml:"max_buffer_size"`
}

// AdvancedConfig defines advanced file extraction options
type AdvancedConfig struct {
	UseMagicDetection bool `yaml:"use_magic_detection"`
	DecodeCompressed  bool `yaml:"decode_compressed"`
	DecodeBase64      bool `yaml:"decode_base64"`
	MaxFilenameLength int  `yaml:"max_filename_length"`
	DeduplicateFiles  bool `yaml:"deduplicate_files"` // Only save each unique file once based on content hash
	// Security analysis options
	ComputeEntropy        bool   `yaml:"compute_entropy"`         // Calculate Shannon entropy
	DetectExecutables     bool   `yaml:"detect_executables"`      // Detect PE/ELF/Mach-O executables
	DetectEmbeddedScripts bool   `yaml:"detect_embedded_scripts"` // Detect embedded VBA/JS/PowerShell
	EnableYaraScanning    bool   `yaml:"enable_yara_scanning"`    // Enable YARA rule matching (requires yara rules path)
	YaraRulesPath         string `yaml:"yara_rules_path"`         // Path to YARA rules directory
	EnableMagika          bool   `yaml:"enable_magika"`           // Enable AI-based file type classification (requires magika CLI in PATH)
	MagikaAssetsDir       string `yaml:"magika_assets_dir"`       // Unused (Rust CLI embeds model), kept for config compatibility
	MagikaModelName       string `yaml:"magika_model_name"`       // Unused (Rust CLI embeds model), kept for config compatibility
}

var (
	globalConfig *Config
	frozenConfig *Config
	configMutex  sync.RWMutex
)

// LoadConfig loads file extraction configuration from a YAML file
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg := GetDefaultConfig()
	if err := yaml.UnmarshalStrict(data, cfg); err != nil {
		return nil, err
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("file extraction config is nil")
	}
	s := cfg.FileExtraction.SizeLimits
	if s.MaxFileSize <= 0 || s.MaxFileSize > 100<<20 || s.MaxFilesPerSession < 0 || s.MaxTotalBytes < 0 || s.MaxInflightBytes <= 0 || s.MaxInflightBytes > 1<<30 {
		return fmt.Errorf("artifact limits require 0 < max_file_size <=100 MiB, nonnegative file count and total and 0 < max_inflight_bytes <=1 GiB")
	}
	if s.MaxScratchBytes < 0 || s.MaxScratchBytes > 16<<30 {
		return fmt.Errorf("max_scratch_bytes must be 0..16 GiB; 0 uses 1 GiB")
	}
	if cfg.FileExtraction.Reassembly.MaxBufferSize < 0 {
		return fmt.Errorf("max_buffer_size cannot be negative")
	}
	if cfg.FileExtraction.Storage.CompressStoredFiles {
		return fmt.Errorf("compress_stored_files is unsupported; use transport decoding or disable this option")
	}
	a := cfg.FileExtraction.Advanced
	if (a.EnableYaraScanning || a.EnableMagika) && !cfg.FileExtraction.HashAlgorithms.SHA256 {
		return fmt.Errorf("artifact analysis requires SHA256 hashing")
	}
	if a.EnableYaraScanning && a.YaraRulesPath == "" {
		return fmt.Errorf("YARA scanning requires yara_rules_path")
	}
	return nil
}

// SetGlobalConfig sets the global configuration
func SetGlobalConfig(cfg *Config) {
	configMutex.Lock()
	defer configMutex.Unlock()
	if cfg == nil {
		globalConfig = nil
		return
	}
	copy := *cfg
	copy.FileExtraction.MimeTypes.Whitelist = append([]string(nil), cfg.FileExtraction.MimeTypes.Whitelist...)
	copy.FileExtraction.MimeTypes.Blacklist = append([]string(nil), cfg.FileExtraction.MimeTypes.Blacklist...)
	globalConfig = &copy
}

// GetGlobalConfig returns the global configuration
func GetGlobalConfig() *Config {
	configMutex.RLock()
	defer configMutex.RUnlock()
	if frozenConfig != nil {
		return cloneConfig(frozenConfig)
	}

	if globalConfig == nil {
		// Return default configuration
		return GetDefaultConfig()
	}

	return cloneConfig(globalConfig)
}

func cloneConfig(cfg *Config) *Config {
	copy := *cfg
	copy.FileExtraction.MimeTypes.Whitelist = append([]string(nil), cfg.FileExtraction.MimeTypes.Whitelist...)
	copy.FileExtraction.MimeTypes.Blacklist = append([]string(nil), cfg.FileExtraction.MimeTypes.Blacklist...)
	return &copy
}

// GetDefaultConfig returns the default configuration
func GetDefaultConfig() *Config {
	return &Config{
		FileExtraction: FileExtractionConfig{
			Enabled: true,
			Protocols: ProtocolsConfig{
				HTTP: true,
				FTP:  true,
				SMTP: true,
				POP3: false,
				IMAP: false,
				SMB:  true,
				IRC:  false,
			},
			SizeLimits: SizeLimitsConfig{
				MaxFileSize:         104857600, // 100MB
				IncludeMissingBytes: true,
				MaxFilesPerSession:  0, // Unlimited
				MaxInflightBytes:    256 << 20,
			},
			HashAlgorithms: HashAlgorithmsConfig{
				MD5:    true,
				SHA1:   true,
				SHA256: true,
			},
			MimeTypes: MimeTypesConfig{
				Whitelist: []string{},
				Blacklist: []string{},
			},
			Storage: StorageConfig{
				OrganizeByMime:      true,
				OrganizeByProtocol:  false,
				OrganizeByDate:      false,
				CompressStoredFiles: false,
				IncludeConnectionID: true,
			},
			IncompleteFiles: IncompleteFilesConfig{
				WriteIncomplete:  false,
				IncompletePrefix: "incomplete-",
			},
			Reassembly: ReassemblyConfig{
				Enabled:          true,
				AllowSparseFiles: true,
				MaxBufferSize:    10485760, // 10MB
			},
			Advanced: AdvancedConfig{
				UseMagicDetection:     true,
				DecodeCompressed:      true,
				DecodeBase64:          true,
				MaxFilenameLength:     255,
				DeduplicateFiles:      true, // Enabled by default - only save each unique file once
				ComputeEntropy:        true,
				DetectExecutables:     true,
				DetectEmbeddedScripts: true,
				EnableYaraScanning:    false, // Disabled by default - requires rules
				YaraRulesPath:         "",
				EnableMagika:          false, // Disabled by default - requires Magika assets and ONNX Runtime
				MagikaAssetsDir:       "",
				MagikaModelName:       "",
			},
		},
	}
}

// IsProtocolEnabled checks if file extraction is enabled for a protocol
func IsProtocolEnabled(protocol string) bool {
	cfg := GetGlobalConfig()
	if !cfg.FileExtraction.Enabled {
		return false
	}

	switch protocol {
	case "HTTP":
		return cfg.FileExtraction.Protocols.HTTP
	case "FTP":
		return cfg.FileExtraction.Protocols.FTP
	case "SMTP", "MAIL":
		return cfg.FileExtraction.Protocols.SMTP
	case "POP3":
		return cfg.FileExtraction.Protocols.POP3
	case "IMAP":
		return cfg.FileExtraction.Protocols.IMAP
	case "SMB":
		return cfg.FileExtraction.Protocols.SMB
	case "IRC":
		return cfg.FileExtraction.Protocols.IRC
	default:
		return false
	}
}

// ShouldExtractMimeType checks if a MIME type should be extracted based on whitelist/blacklist
func ShouldExtractMimeType(mimeType string) bool {
	cfg := GetGlobalConfig()

	// Check whitelist first (if set, only extract whitelisted types)
	if len(cfg.FileExtraction.MimeTypes.Whitelist) > 0 {
		return slices.Contains(cfg.FileExtraction.MimeTypes.Whitelist, mimeType)
	}

	// Check blacklist
	return !slices.Contains(cfg.FileExtraction.MimeTypes.Blacklist, mimeType)
}

// GetMaxFileSize returns the configured maximum file size
func GetMaxFileSize() int64 {
	cfg := GetGlobalConfig()
	return cfg.FileExtraction.SizeLimits.MaxFileSize
}

// ShouldComputeHash checks if a specific hash algorithm should be computed
func ShouldComputeHash(algorithm string) bool {
	cfg := GetGlobalConfig()

	switch algorithm {
	case "MD5":
		return cfg.FileExtraction.HashAlgorithms.MD5
	case "SHA1":
		return cfg.FileExtraction.HashAlgorithms.SHA1
	case "SHA256":
		return cfg.FileExtraction.HashAlgorithms.SHA256
	default:
		return false
	}
}

// IsReassemblyEnabled checks if file reassembly is enabled
func IsReassemblyEnabled() bool {
	cfg := GetGlobalConfig()
	return cfg.FileExtraction.Reassembly.Enabled
}

// ShouldUseMagicDetection checks if magic number detection should be used
func ShouldUseMagicDetection() bool {
	cfg := GetGlobalConfig()
	return cfg.FileExtraction.Advanced.UseMagicDetection
}
