package webui

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
	"gopkg.in/yaml.v2"
)

const issuesDir = "issues"

var errStorageFull = errors.New("Storage limit reached; retry later") //nolint:staticcheck // visitors see this text

var storageCheckInterval = 2 * time.Second

// visitorStorage returns the disk space of all visitor files. Every entry
// counts as at least one block, so many tiny files count too.
func (s *Server) visitorStorage() int64 {
	exempt := make(map[string]bool)
	for _, session := range s.sessionManager.GetAllSessions() {
		if session.IsPreloaded {
			exempt[filepath.Clean(session.OutputDir)] = true
		}
	}
	var total int64
	for _, dir := range append([]string{issuesDir}, serviceStorage[:]...) {
		_ = filepath.WalkDir(filepath.Join(s.serviceConfig.DataDir, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil // removed while walking
			}
			if entry.IsDir() && exempt[path] {
				return filepath.SkipDir
			}
			const block = 4096
			size := int64(0)
			if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
				size = info.Size()
			}
			total += max((size+block-1)/block, 1) * block
			return nil
		})
	}
	return total
}

// checkStorage refuses work that would exceed the total storage limit.
func (s *Server) checkStorage(incoming int64) error {
	if s.serviceConfig == nil || s.sessionManager == nil || s.serviceConfig.MaxStorageBytes <= 0 {
		return nil
	}
	if s.visitorStorage()+incoming > s.serviceConfig.MaxStorageBytes {
		return errStorageFull
	}
	return nil
}

func (s *Server) visitorJob(job *AnalysisJob) bool {
	if !s.isServiceMode || s.serviceConfig == nil || s.sessionManager == nil {
		return false
	}
	session, ok := s.sessionManager.GetSession(job.SessionID)
	return !ok || !session.IsPreloaded
}

// watchStorage cancels a running visitor analysis with errStorageFull once the
// storage limit is reached. The caller must call the function.
func (s *Server) watchStorage(ctx context.Context, job *AnalysisJob) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	stop := func() { cancel(nil) }
	if !s.visitorJob(job) || s.serviceConfig.MaxStorageBytes <= 0 {
		return ctx, stop
	}
	go func() {
		wait := storageCheckInterval
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			started := time.Now()
			if err := s.checkStorage(0); err != nil {
				cancel(err)
				return
			}
			wait = max(storageCheckInterval, 5*time.Since(started))
		}
	}()
	return ctx, stop
}

// discardOutput frees the space of a stopped analysis; the session stays listed.
func discardOutput(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	for _, entry := range entries {
		if name := entry.Name(); name != "session.json" && name != analysisErrorLogName {
			err = errors.Join(err, root.RemoveAll(name))
		}
	}
	return err
}

// limitExtraction lowers the extraction limits of a visitor analysis to those
// of the service.
func (s *Server) limitExtraction(job *AnalysisJob) error {
	if !s.visitorJob(job) {
		return nil
	}
	cfg := file.GetDefaultConfig()
	if err := yaml.UnmarshalStrict(job.ArtifactConfig, cfg); err != nil {
		return err
	}
	limits := &cfg.FileExtraction.SizeLimits
	if maximum := s.serviceConfig.MaxExtractedBytes; maximum > 0 && (limits.MaxTotalBytes == 0 || limits.MaxTotalBytes > maximum) {
		limits.MaxTotalBytes = maximum
	}
	if maximum := s.serviceConfig.MaxExtractedFiles; maximum > 0 && (limits.MaxFilesPerSession == 0 || limits.MaxFilesPerSession > maximum) {
		limits.MaxFilesPerSession = maximum
	}
	encoded, err := encodeArtifactConfig(cfg)
	if err == nil {
		job.ArtifactConfig = encoded
	}
	return err
}
