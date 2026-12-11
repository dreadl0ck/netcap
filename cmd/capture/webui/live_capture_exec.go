//go:build !appstore

package webui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func liveCaptureFailure(err error, out string) string {
	return summariseAnalysisFailure(err, filepath.Join(out, "live-capture.log"))
}

func (s *Server) startLiveHelper(ctx context.Context, args []string, out string) (func() error, error) {
	path, prefix := captureHelperCommand()
	if path == "" {
		return nil, fmt.Errorf("capture helper is unavailable")
	}
	log, err := os.OpenFile(filepath.Join(out, "live-capture.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, append(prefix, args...)...)
	cmd.Env = append(helperEnvironment(), "NC_OWNED_LIVE_STDIN=1")
	cmd.Stdout = log
	cmd.Stderr = log
	// EOF also stops the helper if the desktop app exits unexpectedly.
	control, err := cmd.StdinPipe()
	if err != nil {
		log.Close()
		return nil, err
	}
	cmd.Cancel = control.Close
	cmd.WaitDelay = 30 * time.Second
	if err := s.startCaptureProcess(cmd, captureLive); err != nil {
		control.Close()
		log.Close()
		return nil, err
	}
	// A stopping helper drains in its own slot so the next part can start.
	stopDrain := context.AfterFunc(ctx, func() { s.drainLiveProcess(cmd.Process) })
	return func() error {
		defer log.Close()
		err := cmd.Wait()
		stopDrain()
		s.releaseCaptureProcess(cmd.Process, captureLive)
		s.releaseCaptureProcess(cmd.Process, captureLiveDraining)
		if ctx.Err() != nil && cmd.ProcessState != nil && cmd.ProcessState.Success() {
			return nil
		}
		return err
	}, nil
}

func (s *Server) startCaptureProcess(cmd *exec.Cmd, lane captureProcessLane) error {
	s.currentCmdMutex.Lock()
	defer s.currentCmdMutex.Unlock()
	s.mu.RLock()
	stopping := s.processingStopping
	s.mu.RUnlock()
	if stopping {
		return errAnalysisStopping
	}
	// Live capture runs in its own lane beside offline analysis.
	if s.captureProcesses[lane] != nil {
		if lane == captureLive {
			return errLiveLaneBusy
		}
		return fmt.Errorf("capture helper is already running")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s.captureProcesses[lane] = cmd.Process
	return nil
}

func (s *Server) releaseCaptureProcess(process *os.Process, lane captureProcessLane) {
	s.currentCmdMutex.Lock()
	defer s.currentCmdMutex.Unlock()
	if s.captureProcesses[lane] == process {
		s.captureProcesses[lane] = nil
	}
}

// drainLiveProcess moves a stopping live helper out of the live lane.
func (s *Server) drainLiveProcess(process *os.Process) {
	s.currentCmdMutex.Lock()
	defer s.currentCmdMutex.Unlock()
	if s.captureProcesses[captureLive] == process && s.captureProcesses[captureLiveDraining] == nil {
		s.captureProcesses[captureLive] = nil
		s.captureProcesses[captureLiveDraining] = process
	}
}
