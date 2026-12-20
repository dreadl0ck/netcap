package webui

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/RoaringBitmap/roaring"
	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/types"
)

const (
	connectionCacheSize    = 3
	connectionCacheBytes   = 64 << 20
	connectionMaxRows      = 200_000
	connectionMaxKeys      = 8192
	connectionScanBytes    = 64 << 20
	connectionFrameBytes   = 1 << 20
	connectionBackingBytes = 96 << 20
)

type connectionFilter struct {
	layer, ipVersion, host, srcIP, dstIP, protocol string
	communityIDs                                   map[string]bool
	offset, limit                                  int
	observationID                                  string
	snapshotSequence                               uint64
	// country is an ISO code; countryAddrs are its hosts, resolved per capture.
	country      string
	countryAddrs map[string]bool
}

func parseConnectionFilter(q url.Values) (connectionFilter, error) {
	opts := connectionFilter{
		layer: q.Get("layer"), ipVersion: q.Get("ipVersion"),
		host: q.Get("host"), srcIP: q.Get("srcIP"), dstIP: q.Get("dstIP"), protocol: q.Get("protocol"),
	}
	country, err := parseCountry(q.Get("country"))
	if err != nil {
		return opts, err
	}
	opts.country = country
	if q.Has("observationId") || q.Has("snapshotSequence") {
		if len(q["observationId"]) != 1 || len(q["snapshotSequence"]) != 1 {
			return opts, errors.New("exact connection selection requires one observationId and snapshotSequence")
		}
		opts.observationID = q.Get("observationId")
		if len(opts.observationID) != 64 || strings.Trim(opts.observationID, "0123456789abcdef") != "" {
			return opts, errors.New("invalid connection observation identity")
		}
		sequence, err := strconv.ParseUint(q.Get("snapshotSequence"), 10, 64)
		if err != nil || sequence == 0 {
			return opts, errors.New("invalid connection snapshot sequence")
		}
		opts.snapshotSequence = sequence
	}
	if opts.layer == "" {
		opts.layer = "all"
	}
	if opts.ipVersion == "" {
		opts.ipVersion = "all"
	}
	if _, present := q["limit"]; present {
		n, err := strconv.Atoi(q.Get("limit"))
		if err != nil || n < 1 || n > 1000 {
			return opts, errors.New("limit must be between 1 and 1000")
		}
		opts.limit = n
	}
	if _, present := q["offset"]; present {
		n, err := strconv.Atoi(q.Get("offset"))
		if err != nil || n < 0 {
			return opts, errors.New("offset must be non-negative")
		}
		opts.offset = n
	}
	if len(q["communityId"]) > 0 {
		opts.communityIDs = make(map[string]bool)
		for _, id := range q["communityId"] {
			if id = strings.TrimSpace(id); id != "" {
				opts.communityIDs[id] = true
			}
		}
	}
	return opts, nil
}

func (f connectionFilter) match(row ConnectionSummary) bool {
	if f.observationID != "" && (row.ObservationID != f.observationID || row.SnapshotSequence != f.snapshotSequence) {
		return false
	}
	if f.layer != "" && f.layer != "all" && f.layer != "transport" && f.layer != "network" ||
		f.ipVersion != "" && f.ipVersion != "all" && f.ipVersion != "ipv4" && f.ipVersion != "ipv6" {
		return false
	}
	if f.layer == "transport" && row.TransportProto == "" || f.layer == "network" && row.TransportProto != "" {
		return false
	}
	if f.ipVersion == "ipv4" && row.NetworkProto != "IPv4" || f.ipVersion == "ipv6" && row.NetworkProto != "IPv6" {
		return false
	}
	if f.host != "" && row.SrcIP != f.host && row.DstIP != f.host || f.srcIP != "" && row.SrcIP != f.srcIP || f.dstIP != "" && row.DstIP != f.dstIP {
		return false
	}
	if f.protocol != "" && row.TransportProto != f.protocol && row.ApplicationProto != f.protocol || !f.matchCountry(row) {
		return false
	}
	return len(f.communityIDs) == 0 || row.CommunityID != "" && f.communityIDs[row.CommunityID]
}

type connectionSnapshot struct {
	rows         []ConnectionSummary
	latest       *roaring.Bitmap
	byID, byHost map[string]*roaring.Bitmap
	byProtocol   map[string]*roaring.Bitmap
	bytes        uint64
}

// retainedDataBytes estimates backing storage outside the inline row.
func (row *ConnectionSummary) retainedDataBytes() uint64 {
	n := len(row.DNSResolvedName) + len(row.DNSResolvedAtNs) + len(row.DNSResolutionState) +
		len(row.TimestampFirstNs) + len(row.TimestampLastNs) + len(row.LinkProto) + len(row.NetworkProto) +
		len(row.TransportProto) + len(row.ApplicationProto) + len(row.SrcMAC) + len(row.DstMAC) +
		len(row.SrcIP) + len(row.SrcPort) + len(row.DstIP) + len(row.DstPort) +
		len(row.ServerPortName) + len(row.DetectedProtocolName) + len(row.Ja4lClient) + len(row.Ja4lServer) +
		len(row.Sni) + len(row.CommunityID) + len(row.ObservationID) + len(row.CounterSemantics) + len(row.ObservationBoundary)
	bytes := uint64(n) + uint64(cap(row.Applications))*uint64(unsafe.Sizeof(""))
	for _, app := range row.Applications {
		bytes += uint64(len(app))
	}
	return bytes
}

func newConnectionSnapshot(rows []ConnectionSummary) *connectionSnapshot {
	s := &connectionSnapshot{rows: rows, bytes: uint64(cap(rows)) * uint64(unsafe.Sizeof(ConnectionSummary{}))}
	s.latest = roaring.New()
	newest := make(map[string]int)
	for i, row := range rows {
		if row.ObservationID != "" {
			if previous, ok := newest[row.ObservationID]; ok {
				if row.SnapshotSequence <= rows[previous].SnapshotSequence {
					continue
				}
				s.latest.Remove(uint32(previous))
			}
			newest[row.ObservationID] = i
		}
		s.latest.Add(uint32(i))
	}
	s.bytes += s.latest.GetSizeInBytes()
	if len(rows) <= connectionMaxRows {
		s.byID = make(map[string]*roaring.Bitmap)
		s.byHost = make(map[string]*roaring.Bitmap)
		s.byProtocol = make(map[string]*roaring.Bitmap)
	}
	add := func(postings map[string]*roaring.Bitmap, key string, i int) bool {
		if key == "" {
			return true
		}
		bitmap := postings[key]
		if bitmap == nil {
			if len(s.byID)+len(s.byHost)+len(s.byProtocol) >= connectionMaxKeys {
				return false
			}
			bitmap = roaring.New()
			postings[key] = bitmap
		}
		bitmap.Add(uint32(i))
		return true
	}
	for i := range rows {
		row := &rows[i]
		s.bytes += row.retainedDataBytes()
		if s.byID != nil && (!add(s.byID, row.CommunityID, i) || !add(s.byHost, row.SrcIP, i) ||
			!add(s.byHost, row.DstIP, i) || !add(s.byProtocol, row.TransportProto, i) || !add(s.byProtocol, row.ApplicationProto, i)) {
			s.byID, s.byHost, s.byProtocol = nil, nil, nil
		}
	}
	for _, postings := range []map[string]*roaring.Bitmap{s.byID, s.byHost, s.byProtocol} {
		for key, bitmap := range postings {
			s.bytes += uint64(128+len(key)) + bitmap.GetSizeInBytes()
		}
	}
	return s
}

func (s *connectionSnapshot) selectRows(f connectionFilter) ConnectionsResponse {
	var selected *roaring.Bitmap
	if s.byID != nil {
		intersect := func(bitmap *roaring.Bitmap) {
			if bitmap == nil {
				bitmap = roaring.New()
			}
			if selected == nil {
				selected = bitmap.Clone()
			} else {
				selected.And(bitmap)
			}
		}
		if len(f.communityIDs) > 0 {
			ids := roaring.New()
			for id := range f.communityIDs {
				if bitmap := s.byID[id]; bitmap != nil {
					ids.Or(bitmap)
				}
			}
			intersect(ids)
		}
		if f.host != "" {
			intersect(s.byHost[f.host])
		}
		if f.srcIP != "" {
			intersect(s.byHost[f.srcIP])
		}
		if f.dstIP != "" {
			intersect(s.byHost[f.dstIP])
		}
		if f.protocol != "" {
			intersect(s.byProtocol[f.protocol])
		}
		if f.country != "" {
			hosts := roaring.New()
			for addr := range f.countryAddrs {
				if bitmap := s.byHost[addr]; bitmap != nil {
					hosts.Or(bitmap)
				}
			}
			intersect(hosts)
		}
	}
	response := ConnectionsResponse{Connections: []ConnectionSummary{}}
	appendRow := func(row ConnectionSummary, index uint32) {
		if f.observationID == "" && s.latest != nil && !s.latest.Contains(index) {
			return
		}
		if !f.match(row) {
			return
		}
		if response.TotalCount >= f.offset && (f.limit == 0 || len(response.Connections) < f.limit) {
			response.Connections = append(response.Connections, row)
		}
		response.TotalCount++
	}
	if selected != nil {
		iter := selected.Iterator()
		for iter.HasNext() {
			i := iter.Next()
			appendRow(s.rows[i], i)
		}
	} else {
		for i, row := range s.rows {
			appendRow(row, uint32(i))
		}
	}
	return response
}

func (s *connectionSnapshot) currentRows() []ConnectionSummary {
	if s.latest == nil || s.latest.GetCardinality() == uint64(len(s.rows)) {
		return s.rows
	}
	rows := make([]ConnectionSummary, 0, s.latest.GetCardinality())
	iter := s.latest.Iterator()
	for iter.HasNext() {
		rows = append(rows, s.rows[iter.Next()])
	}
	return rows
}

type connectionCacheEntry struct {
	generation os.FileInfo
	used       time.Time
	ready      chan struct{}
	snapshot   *connectionSnapshot
	err        error
}

var connectionCache = struct {
	sync.Mutex
	entries map[string]*connectionCacheEntry
	bytes   uint64
}{entries: make(map[string]*connectionCacheEntry)}

var (
	connectionBuildSlots      = make(chan struct{}, 2)
	errConnectionBuildBusy    = errors.New("connection inventory builds are busy")
	errConnectionAuditChanged = errors.New("connection audit changed during inventory build; retry")
	errConnectionScanLimit    = errors.New("connection audit exceeds snapshot scan limits")
	errConnectionBackingLimit = errors.New("connection snapshot exceeds retained data limit")
)

func connectionGeneration(outDir string) (os.FileInfo, error) {
	file, info, err := artifactio.Open(outDir, "Connection.ncap.gz")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return auditSnapshotInfo(file, info)
}

func sameConnectionGeneration(a, b os.FileInfo) bool {
	return sameAuditSnapshot(a, b, false)
}

func connectionSnapshotFor(outDir string) (*connectionSnapshot, error) {
	return connectionSnapshotForContext(context.Background(), outDir)
}

func connectionSnapshotForContext(ctx context.Context, outDir string) (*connectionSnapshot, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		generation, err := connectionGeneration(outDir)
		if err != nil {
			return nil, err
		}
		connectionCache.Lock()
		entry := connectionCache.entries[outDir]
		if entry == nil || !sameConnectionGeneration(entry.generation, generation) {
			select {
			case connectionBuildSlots <- struct{}{}:
			default:
				connectionCache.Unlock()
				return nil, errConnectionBuildBusy
			}
			if entry != nil {
				select {
				case <-entry.ready:
					if entry.snapshot != nil {
						connectionCache.bytes -= entry.snapshot.bytes
					}
				default:
				}
			}
			entry = &connectionCacheEntry{generation: generation, ready: make(chan struct{})}
			connectionCache.entries[outDir] = entry
			connectionCache.Unlock()
			snapshot, buildErr := buildConnectionSnapshot(outDir, generation)
			connectionCache.Lock()
			entry.err = buildErr
			entry.snapshot = snapshot
			close(entry.ready)
			if connectionCache.entries[outDir] == entry {
				if buildErr != nil || entry.snapshot.bytes > connectionCacheBytes {
					delete(connectionCache.entries, outDir)
				} else {
					entry.used = time.Now()
					connectionCache.bytes += entry.snapshot.bytes
					connectionEvictLocked()
				}
			}
			connectionCache.Unlock()
			if errors.Is(buildErr, errConnectionAuditChanged) {
				continue
			}
			if buildErr != nil {
				return nil, buildErr
			}
		} else {
			entry.used = time.Now()
			connectionCache.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-entry.ready:
			}
			if errors.Is(entry.err, errConnectionAuditChanged) {
				continue
			}
			if entry.err != nil {
				return nil, entry.err
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		after, err := connectionGeneration(outDir)
		if err != nil {
			return nil, err
		}
		if sameAuditSnapshot(after, generation, true) {
			return entry.snapshot, nil
		}
	}
	return nil, errConnectionAuditChanged
}

func buildConnectionSnapshot(outDir string, generation os.FileInfo) (*connectionSnapshot, error) {
	defer func() { <-connectionBuildSlots }()
	rows, err := readConnectionGeneration(outDir, generation)
	if err != nil {
		return nil, err
	}
	return newConnectionSnapshot(rows), nil
}

func readConnectionGeneration(outDir string, generation os.FileInfo) ([]ConnectionSummary, error) {
	if generation == nil {
		return []ConnectionSummary{}, nil
	}
	f, _, err := artifactio.Open(outDir, "Connection.ncap.gz")
	if errors.Is(err, os.ErrNotExist) {
		return nil, errConnectionAuditChanged
	}
	if err != nil {
		return nil, err
	}
	if !auditSnapshotStillAvailable(f, generation) {
		f.Close()
		return nil, errConnectionAuditChanged
	}
	if generation.Size() > connectionScanBytes {
		f.Close()
		return nil, errConnectionScanLimit
	}
	reader, err := openInventoryAuditReader(f, generation.Size(), context.Background(), types.Type_NC_Connection)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	budget := inventoryAuditBudget{ctx: context.Background(), bodies: connectionScanBytes, rows: connectionMaxRows, frame: connectionFrameBytes}
	rows, readErr := summarizeConnections(func(visit func(*types.Connection) error) error {
		return visitAuditReader(reader, &budget, "Connection", visit)
	}, connectionBackingBytes)
	if !auditSnapshotStillAvailable(f, generation) {
		return nil, errConnectionAuditChanged
	}
	if errors.Is(readErr, errInventoryAuditLimit) {
		return nil, errConnectionScanLimit
	}
	return rows, readErr
}

func connectionEvictLocked() {
	for len(connectionCache.entries) > connectionCacheSize || connectionCache.bytes > connectionCacheBytes {
		var oldestKey string
		var oldest time.Time
		for key, entry := range connectionCache.entries {
			select {
			case <-entry.ready:
				if oldestKey == "" || entry.used.Before(oldest) {
					oldestKey, oldest = key, entry.used
				}
			default:
			}
		}
		if oldestKey == "" {
			return
		}
		connectionCache.bytes -= connectionCache.entries[oldestKey].snapshot.bytes
		delete(connectionCache.entries, oldestKey)
	}
}
