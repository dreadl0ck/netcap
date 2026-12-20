package collector

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStopped is returned when initialization or capture is attempted after Stop.
var ErrStopped = errors.New("collector stopped")

// ErrCaptureActive indicates that the process-wide decoders are already in use.
var ErrCaptureActive = errors.New("another capture is active in this process")

var activeCapture atomic.Pointer[captureLifecycle]

type captureLifecycle struct {
	lifecycleMu      sync.Mutex
	lifecycleStopped bool
	initialized      bool
	producing        bool
	runCtx           context.Context
	runCancel        context.CancelFunc
	producersWG      sync.WaitGroup
	backgroundWG     sync.WaitGroup
	cleanupOnce      sync.Once
	restoreRuntime   func()
}

func (c *captureLifecycle) acquireLocked() error {
	if c.lifecycleStopped {
		return ErrStopped
	}
	if activeCapture.Load() != c && !activeCapture.CompareAndSwap(nil, c) {
		return ErrCaptureActive
	}
	return nil
}

func (c *captureLifecycle) release() {
	if c.restoreRuntime != nil {
		c.restoreRuntime()
		c.restoreRuntime = nil
	}
	activeCapture.CompareAndSwap(c, nil)
}

// PrepareCapture applies runner settings under exclusive ownership. Call Stop
// even if the runner exits before starting collection.
func (c *Collector) PrepareCapture(setup func() (func(), error)) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.producing || c.initialized || c.restoreRuntime != nil {
		return ErrCaptureActive
	}
	if err := c.acquireLocked(); err != nil {
		return err
	}
	restore, err := setup()
	if err != nil {
		c.release()
		return err
	}
	c.restoreRuntime = restore
	return nil
}

// lifecycleMu must be held when creating the shared cancellation context.
func (c *captureLifecycle) contextLocked() context.Context {
	if c.runCtx == nil {
		c.runCtx, c.runCancel = context.WithCancel(context.Background())
	}
	return c.runCtx
}

// A producer must finish before invoking cleanup, which joins all producers.
func (c *captureLifecycle) beginCapture() (context.Context, func(), error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if err := c.acquireLocked(); err != nil {
		return nil, nil, err
	}
	if c.producing {
		return nil, nil, ErrCaptureActive
	}
	c.producing = true
	c.producersWG.Add(1)
	return c.contextLocked(), c.producersWG.Done, nil
}

func (c *captureLifecycle) startBackground(run func(context.Context)) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.lifecycleStopped {
		return
	}
	ctx := c.contextLocked()
	c.backgroundWG.Add(1)
	go func() {
		defer c.backgroundWG.Done()
		run(ctx)
	}()
}

// The producer joins this watcher before releasing its handle or registration.
func interruptCapture(ctx, parent context.Context, closeHandle func()) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			closeHandle()
		case <-parent.Done():
			closeHandle()
		case <-stop:
		}
	}()
	return func() { close(stop); <-done }
}

// liveCaptureResult joins what a finished live capture reports after cleanup.
// Local reassembly loss carries exit code 2, as for offline input.
func (c *Collector) liveCaptureResult(err error) error {
	return errors.Join(err, c.reassemblyCoverageError, c.flowExportError, c.captureEvidenceError, c.artifactAnalysisError)
}

const defaultLiveReadTimeout = 100 * time.Millisecond

// libpcap Close cannot interrupt an idle read until its configured timeout
// expires. Honor explicit positive values; use a short polling interval when
// callers request an unbounded or otherwise invalid timeout.
func (c *Collector) liveReadTimeout() time.Duration {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.config.Timeout <= 0 {
		return defaultLiveReadTimeout
	}
	return c.config.Timeout
}
