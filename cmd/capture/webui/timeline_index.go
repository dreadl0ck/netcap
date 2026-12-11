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
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RoaringBitmap/roaring"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/auditname"
	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/types"
)

// Timeline index sizing. Each event uses 24 bytes, plus 4 bytes for Community
// ID types and interned strings. These caps bound large captures.
const (
	timelineMaxEventsPerType = 2_000_000
	timelineMaxEventsTotal   = 5_000_000
	timelineCacheSize        = 3
)

// Index build states reported to the frontend.
const (
	timelineStateIndexing = "indexing"
	timelineStateReady    = "ready"
	timelineStateError    = "error"
)

// tlEvent is a single indexed audit record occurrence. Src and Dst are indices
// into the owning type index string table so repeated endpoints cost 4 bytes.
type tlEvent struct {
	Time    int64
	Ordinal int32
	Src     int32
	Dst     int32
}

// tlTypeIndex holds the time index for one audit record type (one timeline track).
type tlTypeIndex struct {
	source    timelineFileRef
	Name      string
	Layer     string
	LayerRank int

	// Events is sorted by (Time, Ordinal).
	Events []tlEvent
	// Ends is parallel to Events and only set for record types that carry a
	// validated end timestamp (TimestampFirst/TimestampLast). Nil otherwise.
	Ends        []int64
	MaxDuration int64
	cids        []int32
	extraCIDs   map[int32][]int32
	facetsMu    sync.Mutex
	facetsDone  atomic.Bool
	hosts       map[string]*roaring.Bitmap
	community   map[string]*roaring.Bitmap
	owner       *timelineIndex

	Total     int64 // records present in the file
	Invalid   int64 // records without a usable timestamp
	Truncated bool  // some records are not indexed: event cap or skipped oversized frames
	Skipped   int64 // frames above timelineMaxAuditFrameBytes, counted in Total

	// MetadataTruncated means this track's metadata share ran out: later
	// endpoints and Community IDs were not interned, so host, Community ID and
	// search filters undercount MissingMetadata events.
	MetadataTruncated bool
	MissingMetadata   int64

	MinTime int64
	MaxTime int64

	strings []string
}

func (t *tlTypeIndex) str(i int32) string {
	if i < 0 || int(i) >= len(t.strings) {
		return ""
	}

	return t.strings[i]
}

// hasDuration reports whether this type renders as a bar rather than a point.
func (t *tlTypeIndex) hasDuration() bool { return t.Ends != nil }

// timelineIndex is the complete time index for one output directory.
type timelineIndex struct {
	Generation string
	Types      []*tlTypeIndex
	byName     map[string]*tlTypeIndex

	MinTime      int64
	MaxTime      int64
	CaptureMin   int64
	CaptureMax   int64
	TotalRecords int64
	TotalEvents  int64
	Truncated    bool
	Skipped      int64
	// MetadataTruncated is set when any track has MetadataTruncated.
	MetadataTruncated bool
	facetMu           sync.Mutex
	facetBytes        uint64
}

func (idx *timelineIndex) typeIndex(name string) *tlTypeIndex {
	if idx == nil {
		return nil
	}

	return idx.byName[name]
}

// timelineIndexEntry is a cache slot for one output directory.
type timelineIndexEntry struct {
	cancel         chan struct{}
	fingerprint    string // immutable after creation
	files          []timelineFileRef
	finished       chan struct{}
	metadataBudget int64 // immutable; zero selects timelineMetadataBudget
	eventBudget    int64 // immutable; zero selects timelineMaxEventsTotal

	mu     sync.RWMutex
	state  string
	errMsg string
	done   int64
	total  int64
	index  *timelineIndex

	lastUsed time.Time // guarded by timelineCache
}

// timelineIndexStatus is the snapshot handed to request handlers.
type timelineIndexStatus struct {
	State    string
	Err      string
	Done     int64
	Total    int64
	Index    *timelineIndex
	finished <-chan struct{}
}

var timelineCache = struct {
	sync.Mutex
	entries         map[string]*timelineIndexEntry
	capacityChanged chan struct{}
}{entries: make(map[string]*timelineIndexEntry)}

const timelineSmallInputBytes = 256 << 10
const timelineMaxAuditFrameBytes = 16 << 20

// timelineMetadataBudget bounds interned endpoint and Community ID strings per
// index build. Exhaustion degrades filtering; it never fails the index.
const timelineMetadataBudget int64 = 64 << 20

// timelineMetadataShares splits budget across files without depending on
// worker scheduling: a quarter equally, the rest by stored size.
func timelineMetadataShares(files []timelineFileRef, budget int64) []int64 {
	shares := make([]int64, len(files))
	if len(files) == 0 || budget <= 0 {
		return shares
	}
	n := int64(len(files))
	floor := budget / (4 * n)
	rest := uint64(budget - floor*n)
	var total uint64
	for _, file := range files {
		total += uint64(max(file.size, 0))
	}
	for i, file := range files {
		shares[i] = floor
		if total == 0 {
			shares[i] += int64(rest / uint64(n))
			continue
		}
		hi, lo := bits.Mul64(rest, uint64(max(file.size, 0)))
		if hi >= total {
			shares[i] += int64(rest)
			continue
		}
		part, _ := bits.Div64(hi, lo, total)
		shares[i] += int64(part)
	}
	return shares
}

var (
	timelineBuildSlot      = make(chan struct{}, 1)
	timelineSmallBuildSlot = make(chan struct{}, 1)
)

// timelineFileRef points at one audit record file to index.
type timelineFileRef struct {
	path string
	name string // audit record type name
	size int64
	info os.FileInfo
}

// matches reports whether info is the same snapshot. A live audit file stays
// readable while it grows past the committed prefix the reference was taken at.
func (ref timelineFileRef) matches(info os.FileInfo, allowGrowth bool) bool {
	return sameAuditSnapshot(info, ref.info, allowGrowth)
}

var errTimelineInputChanged = errors.New("timeline input changed")

func (ref timelineFileRef) open() (*os.File, error) {
	f, info, err := artifactio.Open(filepath.Dir(ref.path), filepath.Base(ref.path))
	if err != nil {
		return nil, err
	}
	snapshot, err := auditSnapshotInfo(f, info)
	if err != nil || !ref.matches(snapshot, true) {
		f.Close()
		return nil, errTimelineInputChanged
	}
	return f, nil
}

func sameTimelineFiles(a, b []timelineFileRef) bool {
	if len(a) != len(b) {
		return false
	}
	for i, ref := range a {
		if ref.path != b[i].path || !ref.matches(b[i].info, false) {
			return false
		}
	}
	return true
}

// timelineFilesStillCommitted reports whether every indexed prefix is intact in
// current. Live files may have grown and new live files may have appeared; the
// next request indexes that as a new generation.
func timelineFilesStillCommitted(indexed, current []timelineFileRef) bool {
	byPath := make(map[string]timelineFileRef, len(current))
	for _, ref := range current {
		byPath[ref.path] = ref
	}
	for _, ref := range indexed {
		now, ok := byPath[ref.path]
		if !ok || !ref.matches(now.info, true) {
			return false
		}
		delete(byPath, ref.path)
	}
	for _, added := range byPath {
		if _, live := added.info.(committedAuditInfo); !live {
			return false
		}
	}
	return true
}

func (entry *timelineIndexEntry) matches(fingerprint string, files []timelineFileRef) bool {
	return entry != nil && entry.fingerprint == fingerprint && sameTimelineFiles(entry.files, files)
}

func timelineBuildLane(files []timelineFileRef) (chan struct{}, int) {
	remaining := int64(timelineSmallInputBytes)
	for _, file := range files {
		if file.size <= 0 || file.size > remaining {
			return timelineBuildSlot, 4
		}
		remaining -= file.size
	}
	return timelineSmallBuildSlot, 1
}

// A nil snapshot without an error needs the regular lane.
func snapshotSmallTimeline(files []timelineFileRef, stop <-chan struct{}) ([][]byte, error) {
	remaining := int64(timelineSmallInputBytes)
	snapshots := make([][]byte, 0, len(files))
	for _, ref := range files {
		select {
		case <-stop:
			return nil, errAnalysisStopping
		default:
		}
		data, err := readSmallTimelineFile(ref, remaining)
		if err != nil {
			return nil, fmt.Errorf("index %s: %w", ref.name, err)
		}
		if int64(len(data)) > remaining {
			return nil, nil
		}
		remaining -= int64(len(data))
		snapshots = append(snapshots, data)
	}
	return snapshots, nil
}

func readSmallTimelineFile(ref timelineFileRef, remaining int64) ([]byte, error) {
	f, err := ref.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var reader io.Reader = io.LimitReader(f, ref.size)
	if strings.HasSuffix(ref.path, ".gz") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		reader = gz
	}
	return io.ReadAll(io.LimitReader(reader, remaining+1))
}

const maxTimelineDirectoryEntries = 16_384

// timelineFingerprint identifies the current generation of audit records in
// outDir. Any change in the set of files, their size or mtime invalidates the
// cached index.
func timelineFingerprint(outDir string) (string, []timelineFileRef, error) {
	dir, err := os.Open(outDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "empty", nil, nil
		}

		return "", nil, err
	}
	defer dir.Close()

	compressedSuffix := defaults.FileExtension + ".gz"
	var entries []os.DirEntry
	remaining := maxTimelineDirectoryEntries
	for {
		batch, err := dir.ReadDir(min(256, remaining+1))
		remaining -= len(batch)
		if remaining < 0 {
			return "", nil, fmt.Errorf("timeline directory exceeds %d entries", maxTimelineDirectoryEntries)
		}
		for _, e := range batch {
			if name := e.Name(); !e.IsDir() && (strings.HasSuffix(name, compressedSuffix) || strings.HasSuffix(name, defaults.FileExtension)) {
				entries = append(entries, e)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	filesByType := make(map[string]timelineFileRef, len(entries))
	h := sha256.New()

	for _, e := range entries {
		name := e.Name()
		info, err := e.Info()
		if err != nil {
			return "", nil, fmt.Errorf("inspect timeline input %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return "", nil, fmt.Errorf("timeline input %s is not a regular file", name)
		}
		if info.Size() == 0 {
			continue
		}
		info, err = timelineSnapshotInfo(filepath.Join(outDir, name), info)
		if err != nil {
			return "", nil, fmt.Errorf("inspect timeline input %s: %w", name, err)
		}
		if info.Size() == 0 {
			continue
		}

		if live, ok := info.(committedAuditInfo); ok {
			fmt.Fprintf(h, "%s:%d:%s\n", name, info.Size(), live.commit.Generation)
		} else {
			fmt.Fprintf(h, "%s:%d:%d\n", name, info.Size(), info.ModTime().UnixNano())
		}

		base := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), defaults.FileExtension)
		typeName := auditname.TypeForFile(base)
		if typeName == "" {
			typeName = base // The header check reports it.
		}
		candidate := timelineFileRef{
			path: filepath.Join(outDir, name),
			name: typeName,
			size: info.Size(),
			info: info,
		}
		current, exists := filesByType[typeName]
		if !exists || timelineFilePreferred(candidate.path, current.path, typeName) {
			filesByType[typeName] = candidate
		}
	}

	files := make([]timelineFileRef, 0, len(filesByType))
	for _, file := range filesByType {
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	if len(files) == 0 {
		return "empty", nil, nil
	}

	return hex.EncodeToString(h.Sum(nil))[:16], files, nil
}

// timelineSnapshotInfo bounds a live audit file to its committed prefix.
// Files without a commit sidecar keep their plain stat.
func timelineSnapshotInfo(path string, info os.FileInfo) (os.FileInfo, error) {
	if _, err := os.Lstat(path + ".commit.json"); errors.Is(err, os.ErrNotExist) {
		return info, nil
	}
	f, opened, err := artifactio.Open(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !os.SameFile(info, opened) {
		return nil, errTimelineInputChanged
	}
	return auditSnapshotInfo(f, opened)
}

// timelineFilePreferred orders files holding the same type: the canonical
// name before an alias, then compressed before plain.
func timelineFilePreferred(candidate, current, typeName string) bool {
	canonical := func(path string) bool {
		return strings.HasPrefix(filepath.Base(path), typeName+".")
	}
	if canonical(candidate) != canonical(current) {
		return canonical(candidate)
	}
	return !strings.HasSuffix(current, ".gz") && strings.HasSuffix(candidate, ".gz")
}

// timelineIndexFor returns the index for outDir, kicking off a background build
// when no current index exists.
func timelineIndexFor(outDir string) timelineIndexStatus {
	return timelineIndexWithAdmission(outDir, false)
}

func timelineIndexWithAdmission(outDir string, waitForCapacity bool) timelineIndexStatus {
	return timelineIndexWithBudget(outDir, waitForCapacity, 0)
}

// timelineIndexWithBudget admits a build with an explicit metadata budget.
// A cached generation keeps the budget it was built with.
func timelineIndexWithBudget(outDir string, waitForCapacity bool, metadataBudget int64) timelineIndexStatus {
	fingerprint, files, err := timelineFingerprint(outDir)
	if err != nil {
		return timelineIndexStatus{State: timelineStateError, Err: err.Error()}
	}

	if len(files) == 0 {
		return timelineIndexStatus{
			State: timelineStateReady,
			Index: &timelineIndex{Generation: fingerprint, byName: map[string]*tlTypeIndex{}},
		}
	}

	timelineCache.Lock()

	entry := timelineCache.entries[outDir]
	// Never overlap builds for the same output directory. Files in a live
	// capture can change on every metadata poll; the completed generation will
	// be replaced on the next request if its fingerprint is already stale.
	entryIndexing := false
	if entry != nil {
		entry.mu.RLock()
		entryIndexing = entry.state == timelineStateIndexing
		entry.mu.RUnlock()
	}

	if entry == nil || (!entry.matches(fingerprint, files) && !entryIndexing) {
		if entry == nil && len(timelineCache.entries) >= timelineCacheSize {
			var oldestKey string
			var oldest time.Time
			for key, candidate := range timelineCache.entries {
				candidate.mu.RLock()
				ready := candidate.state != timelineStateIndexing
				candidate.mu.RUnlock()
				if ready && (oldestKey == "" || candidate.lastUsed.Before(oldest)) {
					oldestKey, oldest = key, candidate.lastUsed
				}
			}
			if oldestKey == "" {
				if waitForCapacity {
					if timelineCache.capacityChanged == nil {
						timelineCache.capacityChanged = make(chan struct{})
					}
					pending := timelineCache.capacityChanged
					timelineCache.Unlock()
					return timelineIndexStatus{State: timelineStateIndexing, finished: pending}
				}
				timelineCache.Unlock()

				return timelineIndexStatus{State: timelineStateError, Err: "timeline indexer is busy"}
			}
			delete(timelineCache.entries, oldestKey)
		}

		entry = &timelineIndexEntry{
			cancel:         make(chan struct{}),
			fingerprint:    fingerprint,
			files:          files,
			finished:       make(chan struct{}),
			metadataBudget: metadataBudget,
			state:          timelineStateIndexing,
			total:          int64(len(files)),
		}
		timelineCache.entries[outDir] = entry
		timelineEvictLocked()

		go buildTimelineIndex(entry, outDir, fingerprint, files)
	}

	entry.lastUsed = time.Now()
	timelineCache.Unlock()

	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if !entry.matches(fingerprint, files) {
		// The old build may have finished since the cache admission check.
		return timelineIndexStatus{State: timelineStateIndexing, finished: entry.finished}
	}

	return timelineIndexStatus{
		State:    entry.state,
		Err:      entry.errMsg,
		Done:     entry.done,
		Total:    entry.total,
		Index:    entry.index,
		finished: entry.finished,
	}
}

// timelineEvictLocked drops the least recently used ready entries. Must be
// called while holding timelineCache.
func timelineEvictLocked() {
	for len(timelineCache.entries) > timelineCacheSize {
		var (
			oldestKey string
			oldest    time.Time
		)

		for key, e := range timelineCache.entries {
			e.mu.RLock()
			indexing := e.state == timelineStateIndexing
			e.mu.RUnlock()

			if indexing {
				continue
			}

			if oldestKey == "" || e.lastUsed.Before(oldest) {
				oldestKey, oldest = key, e.lastUsed
			}
		}

		if oldestKey == "" {
			return
		}

		delete(timelineCache.entries, oldestKey)
	}
}

// buildTimelineIndex indexes every audit record file of one generation.
func buildTimelineIndex(entry *timelineIndexEntry, outDir, fingerprint string, files []timelineFileRef) {
	defer func() {
		close(entry.finished)
		timelineCache.Lock()
		if timelineCache.capacityChanged != nil {
			close(timelineCache.capacityChanged)
			timelineCache.capacityChanged = nil
		}
		timelineCache.Unlock()
	}()
	canceled := func() {
		entry.mu.Lock()
		entry.state, entry.errMsg = timelineStateError, "timeline indexing canceled"
		entry.mu.Unlock()
	}
	slot, maxWorkers := timelineBuildLane(files)
	select {
	case slot <- struct{}{}:
	case <-entry.cancel:
		canceled()
		return
	}
	defer func() {
		if slot != nil {
			<-slot
		}
	}()

	defer func() {
		if r := recover(); r != nil {
			entry.mu.Lock()
			entry.state = timelineStateError
			entry.errMsg = fmt.Sprintf("timeline indexing failed: %v", r)
			entry.mu.Unlock()
		}
	}()
	var snapshots [][]byte
	if slot == timelineSmallBuildSlot {
		var err error
		snapshots, err = snapshotSmallTimeline(files, entry.cancel)
		if errors.Is(err, errAnalysisStopping) {
			canceled()
			return
		}
		if err != nil {
			entry.mu.Lock()
			entry.state, entry.errMsg = timelineStateError, err.Error()
			entry.mu.Unlock()
			return
		}
		if snapshots == nil {
			<-slot
			slot = nil
			select {
			case timelineBuildSlot <- struct{}{}:
				slot, maxWorkers = timelineBuildSlot, 4
			case <-entry.cancel:
				canceled()
				return
			}
		}
	}

	workers := runtime.NumCPU()
	if workers > maxWorkers {
		workers = maxWorkers
	}
	if workers > len(files) {
		workers = len(files)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		results  = make([]*tlTypeIndex, 0, len(files))
		next     int64
		done     int64
		failures = make([]error, len(files))
	)

	// Divide the global budgets across tracks before reading. This bounds peak
	// memory during parallel indexing rather than trimming only after every
	// track has already allocated its maximum.
	eventBudget := entry.eventBudget
	if eventBudget <= 0 {
		eventBudget = timelineMaxEventsTotal
	}
	eventShares := timelineMetadataShares(files, eventBudget)
	metadataBudget := entry.metadataBudget
	if metadataBudget <= 0 {
		metadataBudget = timelineMetadataBudget
	}
	metadataShares := timelineMetadataShares(files, metadataBudget)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for {
				select {
				case <-entry.cancel:
					return
				default:
				}
				i := int(atomic.AddInt64(&next, 1)) - 1
				if i >= len(files) {
					return
				}

				var ti *tlTypeIndex
				var err error
				limit := int(min(eventShares[i], timelineMaxEventsPerType))
				if snapshots != nil {
					data := snapshots[i]
					reader := &AuditRecordReader{delimitedReader: delimited.NewReaderWithLimit(bytes.NewReader(data), uint64(max(1, len(data))))}
					ti, err = indexTimelineRecords(reader, files[i].name, limit, metadataShares[i], entry.cancel)
				} else {
					ti, err = indexTimelineType(files[i], limit, metadataShares[i], entry.cancel)
				}

				atomic.AddInt64(&done, 1)

				entry.mu.Lock()
				entry.done = atomic.LoadInt64(&done)
				entry.mu.Unlock()

				if err != nil || ti == nil || len(ti.Events) == 0 && !ti.Truncated {
					if err != nil {
						failures[i] = fmt.Errorf("index %s: %w", files[i].name, err)
					}
					continue
				}

				mu.Lock()
				ti.source = files[i]
				results = append(results, ti)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	select {
	case <-entry.cancel:
		canceled()
		return
	default:
	}

	for _, err := range failures {
		if err != nil {
			entry.mu.Lock()
			entry.state = timelineStateError
			entry.errMsg = err.Error()
			entry.mu.Unlock()
			return
		}
	}
	current, currentFiles, err := timelineFingerprint(outDir)
	if err != nil || current != fingerprint && !timelineFilesStillCommitted(files, currentFiles) || current == fingerprint && !sameTimelineFiles(files, currentFiles) {
		entry.mu.Lock()
		entry.state = timelineStateError
		entry.errMsg = "timeline input changed during indexing"
		if err != nil {
			entry.errMsg = fmt.Sprintf("verify timeline input: %v", err)
		}
		entry.mu.Unlock()
		return
	}
	idx := assembleTimelineIndex(rand.Text(), results)

	entry.mu.Lock()
	entry.index = idx
	entry.state = timelineStateReady
	entry.done = entry.total
	entry.mu.Unlock()

	timelineCache.Lock()
	timelineEvictLocked()
	timelineCache.Unlock()
}

// assembleTimelineIndex orders the tracks, applies the global event budget and
// computes the capture bounds.
func assembleTimelineIndex(fingerprint string, types []*tlTypeIndex) *timelineIndex {
	sort.Slice(types, func(i, j int) bool {
		if types[i].LayerRank != types[j].LayerRank {
			return types[i].LayerRank < types[j].LayerRank
		}

		return types[i].Name < types[j].Name
	})

	idx := &timelineIndex{
		Generation: fingerprint,
		Types:      types,
		byName:     make(map[string]*tlTypeIndex, len(types)),
		MinTime:    math.MaxInt64,
		CaptureMin: math.MaxInt64,
	}

	var total int64
	for _, t := range types {
		t.owner = idx
		total += int64(len(t.Events))
	}

	// Enforce the global budget by trimming the largest tracks first.
	if total > timelineMaxEventsTotal {
		bySize := make([]*tlTypeIndex, len(types))
		copy(bySize, types)
		sort.Slice(bySize, func(i, j int) bool { return len(bySize[i].Events) > len(bySize[j].Events) })

		for _, t := range bySize {
			if total <= timelineMaxEventsTotal {
				break
			}

			excess := total - timelineMaxEventsTotal
			keep := int64(len(t.Events)) - excess
			if keep < 0 {
				keep = 0
			}

			total -= int64(len(t.Events)) - keep
			t.Events = t.Events[:keep]
			if t.Ends != nil {
				t.Ends = t.Ends[:keep]
			}
			if t.cids != nil {
				t.cids = t.cids[:keep]
			}
			t.Truncated = true
			idx.Truncated = true
		}
	}

	for _, t := range types {
		idx.Skipped += t.Skipped
		idx.MetadataTruncated = idx.MetadataTruncated || t.MetadataTruncated
		idx.Truncated = idx.Truncated || t.Truncated
		idx.byName[t.Name] = t
		idx.TotalRecords += t.Total
		if len(t.Events) == 0 {
			continue
		}

		t.MinTime = t.Events[0].Time
		t.MaxTime = t.Events[len(t.Events)-1].Time
		if t.Ends != nil {
			for _, end := range t.Ends {
				if end > t.MaxTime {
					t.MaxTime = end
				}
			}
		}

		idx.TotalEvents += int64(len(t.Events))

		if t.MinTime < idx.MinTime {
			idx.MinTime = t.MinTime
		}
		if t.MaxTime > idx.MaxTime {
			idx.MaxTime = t.MaxTime
		}

		// Packet and stream decoder timestamps describe the actual capture.
		// Abstract records can be created during analysis or span hours, so they
		// must not stretch the default viewport of a short PCAP.
		if t.LayerRank < int(LayerAbstract) {
			if t.Events[0].Time < idx.CaptureMin {
				idx.CaptureMin = t.Events[0].Time
			}
			if last := t.Events[len(t.Events)-1].Time; last > idx.CaptureMax {
				idx.CaptureMax = last
			}
		}

	}

	if idx.MinTime == math.MaxInt64 {
		idx.MinTime = 0
	}
	if idx.CaptureMin == math.MaxInt64 {
		idx.CaptureMin = idx.MinTime
		idx.CaptureMax = idx.MaxTime
	}

	return idx
}

// indexTimelineType reads one audit record file and builds its time index.
func indexTimelineType(ref timelineFileRef, eventLimit int, metadataBudget int64, stop <-chan struct{}) (*tlTypeIndex, error) {
	reader, err := openTimelineAuditReader(ref, func(input io.Reader) io.Reader {
		return analysisStopReader{input: input, stop: stop}
	})
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return indexTimelineRecords(reader, ref.name, eventLimit, metadataBudget, stop)
}

func openTimelineAuditReader(ref timelineFileRef, wrap func(io.Reader) io.Reader) (*AuditRecordReader, error) {
	f, err := ref.open()
	if err != nil {
		return nil, err
	}
	return timelineAuditReaderFromFile(f, ref, wrap)
}

func timelineAuditReaderFromFile(f *os.File, ref timelineFileRef, wrap func(io.Reader) io.Reader) (*AuditRecordReader, error) {
	reader, err := auditRecordReaderFromInput(f, io.NewSectionReader(f, 0, ref.size), strings.HasSuffix(ref.path, ".gz"), wrap)
	if err != nil {
		return nil, err
	}
	reader.delimitedReader = delimited.NewReaderWithLimit(reader.reader, timelineMaxAuditFrameBytes)
	return reader, nil
}

func indexTimelineRecords(reader *AuditRecordReader, typeName string, eventLimit int, metadataBudget int64, stop <-chan struct{}) (*tlTypeIndex, error) {
	header, err := reader.ReadHeader()
	if err != nil {
		return nil, err
	}
	if want, ok := types.Type_value["NC_"+typeName]; !ok || header.Type != types.Type(want) {
		return nil, fmt.Errorf("unexpected audit header type %s for %s", header.Type, typeName)
	}

	layer := GetLayerType(typeName)

	ti := &tlTypeIndex{
		Name:      typeName,
		Layer:     GetLayerName(layer),
		LayerRank: int(layer),
	}

	var (
		intern     = make(map[string]int32)
		ordinal    int32
		durChecked bool
		firstIdx   []int
		lastIdx    []int
		ends       []int64
		cidChecked bool
		cidField   []int
		cidsField  []int
	)

	// Once the share runs out no further string is interned for this track,
	// so the indexed metadata is a stable function of the file.
	var missing bool
	charge := func(n int64) bool {
		if ti.MetadataTruncated || n > metadataBudget {
			ti.MetadataTruncated = true
			missing = true
			return false
		}
		metadataBudget -= n
		return true
	}
	add := func(s string) int32 {
		if s == "" {
			return -1
		}

		if i, ok := intern[s]; ok {
			return i
		}

		if !charge(int64(len(s)) + 64) { // String table and intern map entries.
			return -1
		}
		i := int32(len(ti.strings))
		ti.strings = append(ti.strings, s)
		intern[s] = i

		return i
	}

	for {
		select {
		case <-stop:
			return nil, errAnalysisStopping
		default:
		}
		record, readErr := reader.NextRecord()
		var oversized *delimited.RecordLimitError
		if errors.As(readErr, &oversized) {
			// One large record (for example an HTTP body with payload capture)
			// must not fail the session. Keep ordinals aligned with the file.
			if err := reader.delimitedReader.Discard(oversized.Size); err != nil {
				return nil, err
			}
			ordinal++
			ti.Total++
			ti.Skipped++
			ti.Truncated = true
			continue
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				return nil, readErr
			}
			break
		}

		current := ordinal
		ordinal++
		ti.Total++
		missing = false

		auditRecord, ok := record.(types.AuditRecord)
		if !ok {
			continue
		}

		if !durChecked {
			durChecked = true
			firstIdx, lastIdx = timelineDurationFields(record)
		}
		if !cidChecked {
			cidChecked = true
			if f, ok := reflect.TypeOf(record).Elem().FieldByName("CommunityID"); ok && f.Type.Kind() == reflect.String {
				cidField = f.Index
			}
			if f, ok := reflect.TypeOf(record).Elem().FieldByName("CommunityIDs"); ok && f.Type == reflect.TypeFor[[]string]() {
				cidsField = f.Index
			}
			if cidField != nil || cidsField != nil {
				ti.cids = []int32{}
			}
		}

		ts := auditRecord.Time()
		if ts <= 0 {
			ti.Invalid++

			continue
		}

		if len(ti.Events) >= eventLimit {
			ti.Truncated = true

			continue
		}

		ti.Events = append(ti.Events, tlEvent{
			Time:    ts,
			Ordinal: current,
			Src:     add(auditRecord.Src()),
			Dst:     add(auditRecord.Dst()),
		})
		if ti.cids != nil {
			id := ""
			if cidField != nil {
				id = reflect.ValueOf(record).Elem().FieldByIndex(cidField).String()
			}
			if cidsField != nil {
				values := reflect.ValueOf(record).Elem().FieldByIndex(cidsField).Interface().([]string)
				if len(values) > 0 {
					id = values[0]
					if len(values) > 1 && charge(64+8*int64(len(values)-1)) { // Map entry and growing ordinal list.
						if ti.extraCIDs == nil {
							ti.extraCIDs = make(map[int32][]int32)
						}
						for _, extra := range values[1:] {
							if id := add(extra); id >= 0 {
								ti.extraCIDs[current] = append(ti.extraCIDs[current], id)
							}
						}
					}
				}
			}
			ti.cids = append(ti.cids, add(id))
		}
		if missing {
			ti.MissingMetadata++
		}

		if firstIdx != nil {
			end := timelineEndTimestamp(record, firstIdx, lastIdx, ts)
			ends = append(ends, end)

			if end > ts && end-ts > ti.MaxDuration {
				ti.MaxDuration = end - ts
			}
		}
	}

	if firstIdx != nil && len(ends) == len(ti.Events) {
		ti.Ends = ends
	}

	sort.Stable(tlSorter{events: ti.Events, ends: ti.Ends, cids: ti.cids})

	return ti, nil
}

// timelineDurationFields returns the reflect field indices of the
// TimestampFirst/TimestampLast pair when the record carries a duration.
func timelineDurationFields(record any) (first, last []int) {
	v := reflect.ValueOf(record)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return nil, nil
	}

	t := v.Elem().Type()
	if t.Kind() != reflect.Struct {
		return nil, nil
	}

	f, okFirst := t.FieldByName("TimestampFirst")
	l, okLast := t.FieldByName("TimestampLast")

	if !okFirst || !okLast || f.Type.Kind() != reflect.Int64 || l.Type.Kind() != reflect.Int64 {
		return nil, nil
	}

	return f.Index, l.Index
}

// timelineEndTimestamp reads the validated end timestamp, or 0 when the record
// does not describe a usable interval.
func timelineEndTimestamp(record any, first, last []int, start int64) int64 {
	v := reflect.ValueOf(record).Elem()

	begin := v.FieldByIndex(first).Int()
	end := v.FieldByIndex(last).Int()

	if begin <= 0 || end <= begin || start <= 0 {
		return 0
	}

	return end
}

// tlSorter sorts events by (Time, Ordinal), keeping the parallel Ends slice aligned.
type tlSorter struct {
	events []tlEvent
	ends   []int64
	cids   []int32
}

func (s tlSorter) Len() int { return len(s.events) }

func (s tlSorter) Less(i, j int) bool {
	if s.events[i].Time != s.events[j].Time {
		return s.events[i].Time < s.events[j].Time
	}

	return s.events[i].Ordinal < s.events[j].Ordinal
}

func (s tlSorter) Swap(i, j int) {
	s.events[i], s.events[j] = s.events[j], s.events[i]

	if s.ends != nil {
		s.ends[i], s.ends[j] = s.ends[j], s.ends[i]
	}
	if s.cids != nil {
		s.cids[i], s.cids[j] = s.cids[j], s.cids[i]
	}
}

// lowerBound returns the first index with Time >= ts.
func (t *tlTypeIndex) lowerBound(ts int64) int {
	return sort.Search(len(t.Events), func(i int) bool { return t.Events[i].Time >= ts })
}

// upperBound returns the first index with Time > ts.
func (t *tlTypeIndex) upperBound(ts int64) int {
	return sort.Search(len(t.Events), func(i int) bool { return t.Events[i].Time > ts })
}

// hasEvent validates a record identity in O(log n + records sharing the exact
// timestamp), preventing arbitrary ordinals from forcing a full gzip scan.
func (t *tlTypeIndex) hasEvent(ts int64, ordinal int32) bool {
	lo := t.lowerBound(ts)
	hi := t.upperBound(ts)

	for i := lo; i < hi; i++ {
		if t.Events[i].Ordinal == ordinal {
			return true
		}
	}

	return false
}
