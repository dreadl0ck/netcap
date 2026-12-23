//go:build !appstore

package webui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func (s *Server) recordConnectionSnapshots(ctx context.Context, pass snapshotPass) error {
	executable, prefix := captureHelperCommand()
	if s.devMode && !standaloneCLI() {
		executable, prefix = "net", nil
		if path, err := os.Executable(); err == nil {
			executable = path
		}
	}
	if executable == "" {
		return fmt.Errorf("matching capture helper %q is unavailable for this installation", helperName())
	}
	args := append(prefix, "capture", "-read", pass.input, "-out", pass.out, "-quiet", "-y", "-http", "",
		"-bpf="+pass.bpf, "-include=Connection", "-exclude=", "-allow-partial-input",
		"-connection-snapshot-interval="+pass.interval.String(), "-connection-v09-context="+strconv.FormatBool(pass.v09Context),
		"-dns-resolution-context=true", "-reassemble-connections=false", "-capture-evidence=false", "-flow-exports=false", "-network-detection=false")
	logPath := filepath.Join(pass.out, analysisErrorLogName)
	log, err := os.Create(logPath)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = helperEnvironment(), log, log
	if err := s.startCaptureProcess(cmd, captureSnapshots); err != nil {
		return err
	}
	defer s.releaseCaptureProcess(cmd.Process, captureSnapshots)
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("record connection snapshots: %w: %s", err, lastMeaningfulLogLine(logPath))
	}
	return nil
}
