package webui

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v2"

	"github.com/dreadl0ck/netcap/internal/behavior"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

var errLiveLaneBusy = errors.New("live capture helper is still running")

// Continuous capture defaults: a part closes after 15 minutes or 512 MiB and
// finished parts are deleted oldest first above 4 GiB per session.
const (
	liveDefaultPartMinutes = 15
	liveDefaultPartMB      = 512
	liveDefaultTotalMB     = 4096
)

// liveSession is a continuous capture: one helper per part, rotated in place.
type liveSession struct {
	ID        string
	Interface string
	BPF       string
	Root      string
	Request   liveCaptureRequest
	StartedAt time.Time
	Parts     []*ownedLiveCapture // oldest first; protected by Server.mu
	Stopping  bool
	Completed bool
	Error     string
	Deleted   int // finished parts removed by the disk cap

	stop          func()
	stopRequested chan struct{}
	stopOnce      sync.Once
}

// liveSessionView is the JSON form of a continuous session.
type liveSessionView struct {
	ID          string              `json:"session_id"`
	Interface   string              `json:"interface"`
	Continuous  bool                `json:"continuous"`
	StartedAt   time.Time           `json:"started_at"`
	PartMinutes int                 `json:"partMinutes"`
	PartMB      int64               `json:"partMB"`
	TotalMB     int64               `json:"totalMB"`
	RetentionMB int64               `json:"retentionMB"`
	Stopping    bool                `json:"stopping"`
	Completed   bool                `json:"completed"`
	Error       string              `json:"error,omitempty"`
	DeletedPart int                 `json:"deletedParts,omitempty"`
	Current     string              `json:"currentPart,omitempty"`
	Parts       []*ownedLiveCapture `json:"parts"`
}

func livePartDir(root string, number int) string {
	return filepath.Join(root, fmt.Sprintf("part-%04d", number))
}

// stopLiveSession requests the end of the session. It never takes Server.mu,
// because callers hold it.
func (s *Server) stopLiveSession(session *liveSession) {
	session.stopOnce.Do(func() { close(session.stopRequested) })
}

// superviseLiveSession rotates parts until the session is stopped or a part
// fails. A rotation stops the current helper and starts the next part at once;
// only a shared behavioral baseline forces the next part to wait.
func (s *Server) superviseLiveSession(session *liveSession, current *livePart) {
	request := session.Request
	poll := s.liveRotationPoll
	if poll <= 0 {
		poll = time.Second
	}
	partDuration := time.Duration(request.PartMinutes) * time.Minute
	if s.livePartDuration > 0 {
		partDuration = s.livePartDuration
	}
	var finishing sync.WaitGroup
	finish := func(part *livePart) {
		<-part.exited
		s.finishLivePart(part, part.err)
		s.preserveLiveBehavior(part)
		s.enforceLiveCap(session)
	}
	defer func() {
		finishing.Wait()
		s.mu.Lock()
		session.Completed = true
		if s.ownedLive != nil && s.ownedLive.LiveSession == session.ID {
			s.stopCapture = nil
		}
		s.mu.Unlock()
		s.enforceLiveCap(session)
	}()
	for {
		timer, ticker := time.NewTimer(partDuration), time.NewTicker(poll)
		rotate, stopped, ticks := false, false, 0
	wait:
		for {
			select {
			case <-current.exited:
				break wait
			case <-session.stopRequested:
				stopped = true
				break wait
			case <-timer.C:
				rotate = true
				break wait
			case <-ticker.C:
				size, err := liveOutputSize(current.state.Output, 0)
				if err != nil || size > request.PartMB<<20 {
					rotate = true
					break wait
				}
				if ticks++; ticks%10 == 0 {
					s.enforceLiveCap(session)
				}
			}
		}
		timer.Stop()
		ticker.Stop()
		if !rotate {
			s.mu.Lock()
			if stopped {
				session.Stopping, current.state.Stopping = true, true
			}
			s.mu.Unlock()
			current.state.stopPart()
			finish(current)
			s.mu.Lock()
			if !stopped && session.Error == "" {
				session.Error = cmp.Or(current.state.Error, "capture helper exited unexpectedly")
			}
			s.mu.Unlock()
			return
		}
		previous := current
		previous.state.stopPart()
		if previous.exclusive {
			<-previous.exited
		}
		finishing.Add(1)
		go func() {
			defer finishing.Done()
			finish(previous)
		}()
		number := previous.state.Part + 1
		id, err := randomLiveID()
		var next *livePart
		if err == nil {
			next, _, err = s.startLivePart(request, livePartDir(session.Root, number), id, session, number)
		}
		if err != nil {
			s.mu.Lock()
			session.Error = "start part " + fmt.Sprint(number) + ": " + err.Error()
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		next.state.Cancel = session.stop
		s.registerLivePartLocked(next.state)
		session.Parts = append(session.Parts, next.state)
		s.fileIDToPath[session.ID] = next.state.InputFile
		s.mu.Unlock()
		current = next
	}
}

// enforceLiveCap deletes the oldest finished parts while the session's output
// exceeds its total budget. The running part is never deleted.
func (s *Server) enforceLiveCap(session *liveSession) {
	s.mu.RLock()
	parts := slices.Clone(session.Parts)
	limit := session.Request.TotalMB << 20
	s.mu.RUnlock()
	sizes := make([]int64, len(parts))
	var total int64
	for i, part := range parts {
		sizes[i], _ = liveOutputSize(part.Output, 0)
		total += sizes[i]
	}
	for i, part := range parts {
		if total <= limit {
			return
		}
		s.mu.Lock()
		if part.Completed && slices.Contains(session.Parts, part) {
			if err := s.removeLivePartLocked(part); err == nil {
				total -= sizes[i]
				session.Deleted++
			}
		}
		s.mu.Unlock()
	}
}

// liveDetectionArgs passes the enabled capture-time rules and behavioral
// monitoring to a live helper. Rules the live engine cannot evaluate are
// left out instead of failing the helper.
func (s *Server) liveDetectionArgs(snapshot *jobSettings, out, iface string) ([]string, bool, error) {
	var args []string
	if config := liveRulesConfig(snapshot.Rules); config != nil {
		data, err := yaml.Marshal(config)
		if err != nil {
			return nil, false, err
		}
		path := filepath.Join(out, "live-rules.yml")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, false, err
		}
		args = append(args, "-rules="+path)
	}
	options, err := s.liveBehaviorOptions(snapshot)
	if err != nil || !options.Enabled {
		return args, false, err
	}
	baseline := s.liveBehaviorBaseline(iface)
	if options.Baseline != "" {
		if _, err := os.Stat(baseline); errors.Is(err, os.ErrNotExist) {
			if err := behavior.SeedTemplate(options.Baseline, baseline); err != nil {
				return nil, false, err
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(baseline), 0o700); err != nil {
		return nil, false, err
	}
	options.Baseline = ""
	args = append(args, behaviorJobArgs(options)...)
	return append(args, "-behavior-baseline", baseline), true, nil
}

func (s *Server) liveBehaviorOptions(snapshot *jobSettings) (BehaviorOptions, error) {
	return copyBehaviorOptions(snapshot.Runtime.Behavior), nil
}

// liveBehaviorBaseline is the persistent per-interface baseline shared by every
// live capture on that interface.
func (s *Server) liveBehaviorBaseline(iface string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, iface)
	return filepath.Join(s.baseOutDir, ".live-behavior", name, "Behavior.json")
}

// preserveLiveBehavior copies the shared baseline into a finished part so the
// behavior view of that part keeps working.
func (s *Server) preserveLiveBehavior(part *livePart) {
	if !part.exclusive {
		return
	}
	data, err := os.ReadFile(s.liveBehaviorBaseline(part.state.Interface))
	if err == nil {
		_ = os.WriteFile(filepath.Join(part.state.Output, "Behavior.json"), data, 0o600)
	}
}

// liveRulesConfig keeps the enabled rules a capture-time engine accepts.
func liveRulesConfig(config *rules.Config) *rules.Config {
	if config == nil {
		return nil
	}
	live := &rules.Config{Description: "live capture rules", CaptureTime: config.CaptureTime, ConnectionPortGates: config.ConnectionPortGates}
	for _, rule := range config.Rules {
		if rule == nil || !rule.Enabled || config.CaptureTime == nil && rule.Sequence != nil && rule.Sequence.AfterType != "" {
			continue
		}
		live.Rules = append(live.Rules, rule)
	}
	if len(live.Rules) == 0 {
		return nil
	}
	if compileLiveRules(live) == nil {
		return live
	}
	kept := live.Rules[:0:0]
	for _, rule := range live.Rules {
		single := &rules.Config{CaptureTime: live.CaptureTime, ConnectionPortGates: live.ConnectionPortGates, Rules: []*rules.Rule{rule}}
		if compileLiveRules(single) == nil {
			kept = append(kept, rule)
		}
	}
	if live.Rules = kept; len(kept) == 0 {
		return nil
	}
	return live
}

type discardAlerts struct{}

func (discardAlerts) WriteAlert(*types.Alert) error { return nil }

func compileLiveRules(config *rules.Config) error {
	_, err := rules.NewEngineFromConfig(config, discardAlerts{})
	return err
}

func (discardAlerts) Close() error { return nil }
