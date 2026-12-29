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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/defaults"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	magikapkg "github.com/dreadl0ck/netcap/internal/magika"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

// sanitizeStringFields sanitizes string fields to ensure valid UTF-8 for protobuf encoding.
func sanitizeStringFields(source, host, contentType, cTypeDetected, flowDirection string) (string, string, string, string, string) {
	return utils.SanitizeUTF8(source),
		utils.SanitizeUTF8(host),
		utils.SanitizeUTF8(contentType),
		utils.SanitizeUTF8(cTypeDetected),
		utils.SanitizeUTF8(flowDirection)
}

var saveFileLog = zap.NewNop()

// Protect dedup lookup through publication, and filename allocation across contents.
var saveFileLocks [256]sync.Mutex

// SetSaveFileLogger sets the logger for file saving operations
func SetSaveFileLogger(logger *zap.Logger) {
	saveFileLog = logger
}

// SaveFileEnhanced is an enhanced version of SaveFile with support for:
// - Multiple hash algorithms (MD5, SHA1, SHA256)
// - Better content type detection
// - Depth tracking for nested files
// - Parent file tracking
// - Flow direction tracking
// - Protocol tracking (HTTP, FTP, SMB, SMTP, IRC, etc.)
// - Configuration-based filtering and settings
func SaveFileEnhanced(
	conv *core.ConversationInfo,
	source, name string,
	err error,
	body []byte,
	encoding []string,
	host string,
	contentType string,
	depth int,
	parentFileID string,
	flowDirection string,
	protocol string,
) error {
	extractionErr := err
	saveFileLog.Info("SaveFileEnhanced",
		zap.String("source", source),
		zap.String("name", name),
		zap.Error(err),
		zap.Int("bodyLength", len(body)),
		zap.Strings("encoding", encoding),
		zap.String("host", host),
		zap.Int("depth", depth),
		zap.String("flowDirection", flowDirection),
		zap.String("protocol", protocol),
	)

	// Check if file extraction is enabled globally
	cfg := GetGlobalConfig()
	if !cfg.FileExtraction.Enabled {
		return nil
	}

	// Prevent saving zero bytes
	if len(body) == 0 {
		return nil
	}
	if err := admitArtifact(); err != nil {
		RecordExtractionIssue(err)
		return err
	}

	// Check size limits
	if cfg.FileExtraction.SizeLimits.MaxFileSize > 0 && int64(len(body)) > cfg.FileExtraction.SizeLimits.MaxFileSize {
		saveFileLog.Info("File exceeds size limit, skipping",
			zap.Int("size", len(body)),
			zap.Int64("limit", cfg.FileExtraction.SizeLimits.MaxFileSize),
		)
		err := fmt.Errorf("artifact exceeds configured byte limit")
		RecordExtractionIssue(err)
		return err
	}

	if name == "" || name == "/" {
		name = "unknown"
	}

	// Compute content hash BEFORE writing for deduplication
	// This decodes gzip/deflate/base64 content to hash the actual content
	// and tracks compression information for the audit record
	contentInfo, hashErr := ComputeContentHash(body, encoding)
	defer func() {
		if contentInfo != nil && contentInfo.release != nil {
			contentInfo.release()
		}
	}()
	RecordExtractionIssue(hashErr)
	RecordExtractionIssue(extractionErr)
	if hashErr != nil {
		saveFileLog.Error("failed to compute content hash",
			zap.String("ident", conv.Ident),
			zap.Error(hashErr),
		)
		// Continue with original body if hash computation fails
		// ComputeContentHash retains the original bytes and their SHA-256 on failure.
		if cfg.FileExtraction.Advanced.DecodeCompressed && !errors.Is(hashErr, ErrArtifactLimit) && cfg.FileExtraction.SizeLimits.IncludeMissingBytes && len(encoding) == 1 && strings.EqualFold(strings.TrimSpace(encoding[0]), "gzip") {
			if decoded, release, decodeErr := recoverGzipPrefix(body, GetMaxFileSize()); decoded != nil {
				prefixErr := SaveFileEnhanced(conv, source+" decoded-prefix", "decoded-"+name, errors.Join(extractionErr, decodeErr), decoded, nil, host, contentType, depth+1, contentInfo.Hash, flowDirection, protocol)
				release()
				RecordExtractionIssue(prefixErr)
			} else if errors.Is(decodeErr, errSharedArtifactBudget) {
				RecordExtractionIssue(decodeErr)
			}
		}
	}
	return savePreparedFile(conv, source, name, extractionErr, contentInfo, &artifactData{bytes: contentInfo.DecodedContent}, hashErr, host, contentType, depth, parentFileID, flowDirection, protocol)
}

func savePreparedFile(conv *core.ConversationInfo, source, name string, extractionErr error, contentInfo *ContentInfo, content *artifactData, hashErr error, host, contentType string, depth int, parentFileID, flowDirection, protocol string) error {
	cfg := GetGlobalConfig()
	err := extractionErr
	if name == "" || name == "/" {
		name = "unknown"
	}
	streamMissing, initialLossUnknown := conversationLoss(conv)
	if conv.FragmentError != nil {
		return conv.FragmentError
	}
	completeness := transportQualifications(conv)
	if conv.FragmentError != nil {
		return conv.FragmentError
	}
	if extractionErr != nil {
		completeness = append(completeness, "extraction-error")
	}
	if hashErr != nil {
		if errors.Is(hashErr, ErrContentDecodeDisabled) {
			completeness = append(completeness, "content-decoding-disabled")
		} else {
			completeness = append(completeness, "content-decoding-error")
		}
	}
	if streamMissing > 0 {
		completeness = append(completeness, "unattributed-stream-gap")
	}
	if initialLossUnknown {
		completeness = append(completeness, "unknown-initial-stream-loss")
	}
	isComplete := len(completeness) == 0
	if isComplete {
		completeness = append(completeness, "no-reported-loss")
	}

	// Log compression info if file was compressed
	if contentInfo.WasCompressed {
		saveFileLog.Info("Decompressed file content",
			zap.String("ident", conv.Ident),
			zap.String("name", name),
			zap.String("compressionType", contentInfo.CompressionType),
			zap.Int64("compressedSize", contentInfo.CompressedSize),
			zap.Int64("decompressedSize", content.Size()),
		)
	}

	// Enhanced content type detection (if enabled) - run on DECOMPRESSED content
	var cTypeDetected string
	var accurate bool

	if cfg.FileExtraction.Advanced.UseMagicDetection {
		// Use decompressed content for accurate magic detection
		cTypeDetected, accurate = content.Detect()
	} else {
		cTypeDetected = trimEncoding(contentType)
		if cTypeDetected == "" {
			cTypeDetected = "application/octet-stream"
		}
	}

	cTypeDetected = safeMIMEPath(cTypeDetected)
	// Use detected type if more accurate than provided
	if accurate && contentType == "" {
		contentType = cTypeDetected
	}

	// Check MIME type filtering
	if !ShouldExtractMimeType(cTypeDetected) {
		saveFileLog.Debug("MIME type filtered, skipping extraction",
			zap.String("mimeType", cTypeDetected),
		)
		return nil
	}

	// Root path based on content type
	root := path.Join(decoderconfig.Instance.Out, decoderconfig.Instance.FileStorage)
	if cfg.FileExtraction.Storage.OrganizeByProtocol {
		label := strings.ToUpper(protocol)
		if len(label) == 0 || len(label) > 64 || strings.ContainsFunc(label, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') }) {
			label = "UNKNOWN"
		}
		root = path.Join(root, label)
	}
	if cfg.FileExtraction.Storage.OrganizeByDate {
		label := "unknown-date"
		if !conv.FirstClientPacket.IsZero() {
			label = conv.FirstClientPacket.UTC().Format("2006-01-02")
		}
		root = path.Join(root, label)
	}
	if cfg.FileExtraction.Storage.OrganizeByMime {
		root = path.Join(root, cTypeDetected)
	}

	// File extension based on detected content type
	ext := ExtensionForContentType(cTypeDetected)
	if ext == "" {
		ext = ".bin"
	}

	// File basename
	digest := contentInfo.Hash
	if decoded, e := hex.DecodeString(digest); e != nil || len(decoded) != 32 {
		hashes, e := content.Hashes()
		if e != nil {
			return e
		}
		digest = hashes.SHA256
	}
	stem := digest
	base := stem + ext

	if err != nil {
		stem = "incomplete-" + stem
		base = stem + ext
	}

	// Determine filename
	fileName := name
	if fileName == "" {
		fileName = "artifact"
	}

	// Create directory structure
	if err := os.MkdirAll(root, defaults.DirectoryPermission); err != nil {
		saveFileLog.Error("failed to create directory",
			zap.String("path", root),
			zap.Int("perm", defaults.DirectoryPermission),
			zap.Error(err),
		)
	}

	base = path.Join(root, base)

	if base == decoderconfig.Instance.FileStorage {
		base = path.Join(decoderconfig.Instance.Out, decoderconfig.Instance.FileStorage, "noname")
	}

	// Check for duplicate content using deduplication cache
	bucket, _ := strconv.ParseUint(digest[:2], 16, 8)
	publicationLock := &saveFileLocks[bucket]
	publicationLock.Lock()
	locked := true
	defer func() {
		if locked {
			publicationLock.Unlock()
		}
	}()

	var target string
	var length int64
	var hashes FileHashes
	var isDuplicate bool

	if cfg.FileExtraction.Advanced.DeduplicateFiles && contentInfo.Hash != "" {
		// Check if we've already saved a file with this content hash (lookup only, don't register yet)
		existingPath, duplicate := GetDedupCache().Lookup(contentInfo.Hash)
		if duplicate {
			// Verify the file still exists on disk before using it
			if _, statErr := os.Stat(existingPath); statErr == nil {
				// File with identical content already exists - reuse existing path
				target = existingPath
				length = content.Size()
				isDuplicate = true

				// Update stats
				GetDedupCache().mu.Lock()
				GetDedupCache().stats.TotalFiles++
				GetDedupCache().stats.DuplicateFiles++
				GetDedupCache().stats.BytesSaved += length
				GetDedupCache().mu.Unlock()

				saveFileLog.Info("Skipping duplicate file (content already saved)",
					zap.String("ident", conv.Ident),
					zap.String("name", name),
					zap.String("existingPath", existingPath),
					zap.String("contentHash", contentInfo.Hash),
					zap.Int64("size", length),
				)
			}
			// If file doesn't exist anymore, fall through to save it again
		}
	}

	// If not a duplicate, save the file to disk
	if !isDuplicate {
		if err := admitStoredBytes(content.Size()); err != nil {
			RecordExtractionIssue(err)
			return err
		}
		// Handle duplicate filenames
		target = base
		n := 0
		for {
			if _, errStat := os.Stat(target); errStat != nil {
				break
			}

			target = path.Join(root, stem+"-"+strconv.Itoa(n)+ext)
			n++
		}

		// Create file for writing
		f, err := os.CreateTemp(path.Dir(target), ".netcap-artifact-")
		if err != nil {
			RecordArtifactWriteError(err)
			saveFileLog.Error("failed to create file",
				zap.String("ident", conv.Ident),
				zap.String("target", target),
				zap.Error(err),
			)
			return err
		}

		defer os.Remove(f.Name())
		// Use streaming hash writer for efficiency
		hashWriter := NewStreamingHashWriter(f)

		// Always use the fully decoded content (gzip/deflate/base64 already decoded by ComputeContentHash)
		r := content.Reader()

		// Copy data while computing hashes
		w, errCopy := io.Copy(hashWriter, r)
		errClose := hashWriter.Close()
		if errCopy != nil {
			RecordArtifactWriteError(errCopy)
			saveFileLog.Error("failed to save file",
				zap.String("ident", conv.Ident),
				zap.String("target", target),
				zap.Int64("bytesWritten", w),
				zap.Error(errCopy),
			)
			return errCopy
		} else {
			length = w
			saveFileLog.Debug("saved file",
				zap.String("ident", conv.Ident),
				zap.String("target", target),
				zap.Int64("bytesWritten", w),
			)
		}
		if errClose != nil {
			RecordArtifactWriteError(errClose)
			return errClose
		}
		// Publish complete bytes atomically without replacing an existing artifact.
		if err := os.Link(f.Name(), target); err != nil {
			RecordArtifactWriteError(err)
			return err
		}
		if err := os.Remove(f.Name()); err != nil {
			RecordArtifactWriteError(err)
			return err
		}

		// Register in dedup cache AFTER successful write with final path
		if cfg.FileExtraction.Advanced.DeduplicateFiles && contentInfo.Hash != "" {
			GetDedupCache().mu.Lock()
			GetDedupCache().hashToPath[contentInfo.Hash] = target
			GetDedupCache().stats.TotalFiles++
			GetDedupCache().stats.UniqueFiles++
			GetDedupCache().mu.Unlock()
		}

		// Get computed hashes (selective based on config)
		allHashes := hashWriter.GetHashes()
		hashes = FileHashes{}

		if ShouldComputeHash("MD5") {
			hashes.MD5 = allHashes.MD5
		}
		if ShouldComputeHash("SHA1") {
			hashes.SHA1 = allHashes.SHA1
		}
		if ShouldComputeHash("SHA256") {
			hashes.SHA256 = allHashes.SHA256
		}
	} else {
		// For duplicates, compute hashes from the decoded content
		allHashes, e := content.Hashes()
		if e != nil {
			return e
		}
		hashes = FileHashes{}

		if ShouldComputeHash("MD5") {
			hashes.MD5 = allHashes.MD5
		}
		if ShouldComputeHash("SHA1") {
			hashes.SHA1 = allHashes.SHA1
		}
		if ShouldComputeHash("SHA256") {
			hashes.SHA256 = allHashes.SHA256
		}
	}

	// Set the value for the provided content type if none was provided
	if contentType == "" {
		contentType = cTypeDetected
	}

	// Determine flow direction if not provided
	if flowDirection == "" {
		flowDirection = "unknown"
	}

	publicationLock.Unlock()
	locked = false
	// File observations remain independent of content/analysis deduplication.
	analysis, analysisErr := content.Analyze(fileName)
	if analysisErr != nil {
		RecordExtractionIssue(analysisErr)
		return analysisErr
	}
	if mediaType, _, _ := mime.ParseMediaType(contentType); mediaType == "text/html" && analysis.TrueFileType == "application/javascript" {
		prefix := content.bytes
		if content.facts != nil {
			prefix = content.facts.prefix
		}
		if declaredHTMLDocument(prefix) {
			analysis.TrueFileType = "text/html"
			analysis.TypeMismatch = false
		}
	}

	// AI-based file type classification (if enabled)
	var magikaResult *magikapkg.Result
	if currentAnalysis() != nil {
		var spool *artifactData
		if content.file != nil {
			spool = content
		}
		analysis.YaraMatches, magikaResult = analyzeStored(target, contentInfo.Hash, content.AnalyzerBytes, spool)
	} else if cfg.FileExtraction.Advanced.EnableYaraScanning || cfg.FileExtraction.Advanced.EnableMagika {
		data, release, e := content.AnalyzerBytes()
		if e != nil {
			RecordExtractionIssue(e)
			return e
		}
		defer release()
		if content.file != nil && cfg.FileExtraction.Advanced.EnableYaraScanning {
			if scanner := GetGlobalYaraScanner(); scanner != nil {
				if matches, e := scanner.ScanBytes(data); e == nil {
					analysis.YaraMatches = matches
				}
			}
		}
		if cfg.FileExtraction.Advanced.EnableMagika && magikapkg.IsEnabled() {
			magikaResult, err = magikapkg.ClassifyBytes(data)
		}
		if err != nil {
			saveFileLog.Warn("magika classification failed",
				zap.String("name", name),
				zap.Error(err),
			)
			err = nil
		}
	}

	// Sanitize string fields to ensure valid UTF-8 for protobuf encoding
	sanitizedSource, sanitizedHost, sanitizedContentType, sanitizedCTypeDetected, sanitizedFlowDirection :=
		sanitizeStringFields(source, host, contentType, cTypeDetected, flowDirection)

	// An identical representation of the same directional wire span is one observation.
	// Different transfers and different partial representations remain independent.
	if cfg.FileExtraction.Advanced.DeduplicateFiles && depth == 0 && protocol == "HTTP" && conv.ArtifactRangeEnd > conv.ArtifactRangeStart && conv.Ident != "" {
		key := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q %d %d %d %s %q", root, conv.NetworkScope, conv.Ident, flowDirection,
			conv.FirstClientPacket.UnixNano(), conv.ArtifactRangeStart, conv.ArtifactRangeEnd, digest, completeness))
		if GetDedupCache().duplicateOccurrence(key) {
			return nil
		}
	}
	// Write file record with security analysis fields and compression info
	WriteFileEnhanced(&types.File{
		Timestamp:           conv.FirstClientPacket.UnixNano(),
		Name:                utils.SanitizeUTF8(fileName),
		Length:              length,
		Hash:                hashes.MD5, // Keep for backward compatibility
		Location:            target,
		Ident:               conv.Ident,
		Source:              sanitizedSource,
		ContentType:         sanitizedContentType,
		ContentTypeDetected: sanitizedCTypeDetected,
		SrcIP:               conv.ClientIP,
		DstIP:               conv.ServerIP,
		SrcPort:             conv.ClientPort,
		DstPort:             conv.ServerPort,
		Host:                sanitizedHost,
		Hashes: &types.FileHashes{
			MD5:    hashes.MD5,
			SHA1:   hashes.SHA1,
			SHA256: hashes.SHA256,
		},
		Depth:                    int32(depth),
		MissingBytes:             0, // TODO: Track from reassembly
		IsComplete:               isComplete,
		CompletenessReason:       strings.Join(completeness, ","),
		StreamMissingBytes:       streamMissing,
		StreamInitialLossUnknown: initialLossUnknown,
		ParentFileID:             utils.SanitizeUTF8(parentFileID),
		FlowDirection:            sanitizedFlowDirection,
		ConnectionUID:            conv.Ident,
		Protocol:                 utils.SanitizeUTF8(protocol),
		// Security analysis fields
		Entropy:             analysis.Entropy,
		MagicBytes:          analysis.MagicBytes,
		TrueFileType:        utils.SanitizeUTF8(analysis.TrueFileType),
		TypeMismatch:        analysis.TypeMismatch,
		IsPEExecutable:      analysis.IsPEExecutable,
		IsELFExecutable:     analysis.IsELFExecutable,
		IsMachO:             analysis.IsMachO,
		HasEmbeddedScript:   analysis.HasEmbeddedScript,
		IsPasswordProtected: analysis.IsPasswordProtected,
		YaraMatches:         analysis.YaraMatches,
		IsKnownMalware:      analysis.IsKnownMalware,
		ThreatName:          utils.SanitizeUTF8(analysis.ThreatName),
		CommunityID:         conv.CommunityID,
		// Compression tracking fields
		WasCompressed:   contentInfo.WasCompressed,
		CompressionType: contentInfo.CompressionType,
		CompressedSize:  contentInfo.CompressedSize,
		// AI-based file type classification (Magika)
		MagikaLabel:       magikaLabel(magikaResult),
		MagikaMimeType:    magikaMimeType(magikaResult),
		MagikaGroup:       magikaGroup(magikaResult),
		MagikaDescription: magikaDescription(magikaResult),
		MagikaIsText:      magikaIsText(magikaResult),
	})

	return nil
}

func safeMIMEPath(value string) string {
	typ, _, err := mime.ParseMediaType(value)
	parts := strings.Split(typ, "/")
	if err != nil || len(parts) != 2 || parts[1] == "." || parts[1] == ".." {
		return "application/octet-stream"
	}
	switch parts[0] {
	case "application", "audio", "font", "image", "message", "model", "multipart", "text", "video":
		return typ
	}
	return "application/octet-stream"
}

func conversationLoss(conv *core.ConversationInfo) (int64, bool) {
	if evidence, ok := conv.Source.(*sourceFileEvidence); ok {
		return evidence.missing, evidence.unknown
	}
	if conv.Source != nil {
		var missing int64
		var unknown bool
		for fragment := range conv.Fragments() {
			if data, ok := fragment.(*core.StreamData); ok {
				if data.SkippedBytes < 0 {
					unknown = true
				} else {
					missing += int64(data.SkippedBytes)
				}
			}
		}
		return missing, unknown
	}
	fragments := conv.Data
	if len(conv.ClientData)+len(conv.ServerData) > 0 {
		fragments = append(append(core.DataFragments(nil), conv.ClientData...), conv.ServerData...)
	}
	var missing int64
	var unknown bool
	for _, fragment := range fragments {
		if data, ok := fragment.(*core.StreamData); ok && data != nil {
			if data.SkippedBytes < 0 {
				unknown = true
			} else {
				missing += int64(data.SkippedBytes)
			}
		}
	}
	return missing, unknown
}

// trimEncoding removes encoding information from content type
func trimEncoding(contentType string) string {
	if idx := strings.Index(contentType, ";"); idx > 0 {
		return strings.TrimSpace(contentType[:idx])
	}
	return contentType
}

// magikaLabel safely extracts the label from a possibly-nil Magika result.
func magikaLabel(r *magikapkg.Result) string {
	if r == nil {
		return ""
	}
	return r.Label
}

// magikaMimeType safely extracts the MIME type from a possibly-nil Magika result.
func magikaMimeType(r *magikapkg.Result) string {
	if r == nil {
		return ""
	}
	return r.MimeType
}

// magikaGroup safely extracts the group from a possibly-nil Magika result.
func magikaGroup(r *magikapkg.Result) string {
	if r == nil {
		return ""
	}
	return r.Group
}

// magikaDescription safely extracts the description from a possibly-nil Magika result.
func magikaDescription(r *magikapkg.Result) string {
	if r == nil {
		return ""
	}
	return r.Description
}

// magikaIsText safely extracts the IsText flag from a possibly-nil Magika result.
func magikaIsText(r *magikapkg.Result) bool {
	if r == nil {
		return false
	}
	return r.IsText
}

// createContentTypePathIfRequired creates a directory for a content type if it doesn't exist
func createContentTypePathIfRequired(path string) {
	if err := os.MkdirAll(path, defaults.DirectoryPermission); err != nil {
		saveFileLog.Error("failed to create content type directory",
			zap.String("path", path),
			zap.Error(err),
		)
	}
}
