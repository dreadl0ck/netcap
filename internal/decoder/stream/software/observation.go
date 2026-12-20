package software

import (
	"bytes"
	"slices"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/exploit"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/vulnerability"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// Stream workers report observations of one identity in no particular order,
// so a record must not depend on which arrived first: the earliest observation
// supplies the descriptive fields, lists are the union of all observations, and
// CVE lookups run once on the final record.

// representativeKey orders observations that share a timestamp.
func representativeKey(s *types.Software) []byte {
	c := proto.Clone(s).(*types.Software)
	for _, list := range softwareLists(c) {
		*list = nil
	}
	c.InstanceCount, c.HasKnownVulnerabilities = 0, false
	data, _ := proto.Marshal(c)
	return data
}

func preferObservation(current, candidate *types.Software) bool {
	// One response often yields the same product from several detectors, and
	// a flow-level detector can stamp an earlier time than the packet that
	// carried the stronger evidence.
	if a, b := observationConfidence(candidate), observationConfidence(current); a != b {
		return a > b
	}
	if candidate.Timestamp != current.Timestamp {
		return candidate.Timestamp < current.Timestamp
	}
	return bytes.Compare(representativeKey(candidate), representativeKey(current)) < 0
}

// adoptObservation replaces current's descriptive fields when candidate is the
// preferred observation and keeps the earliest timestamp. Lists are merged by
// the caller, because the stored path keeps them outside the record.
func adoptObservation(current, candidate *types.Software) {
	first := min(current.Timestamp, candidate.Timestamp)
	if preferObservation(current, candidate) {
		lists := [4][]string{current.Flows, current.CommunityIDs, current.DeviceProfiles, current.DPIResults}
		known := current.HasKnownVulnerabilities
		*current = *proto.Clone(candidate).(*types.Software)
		current.Flows, current.CommunityIDs, current.DeviceProfiles, current.DPIResults = lists[0], lists[1], lists[2], lists[3]
		current.HasKnownVulnerabilities = known
	}
	current.Timestamp = first
}

func unionLists(current, candidate *types.Software) {
	from := softwareLists(candidate)
	for i, list := range softwareLists(current) {
		for _, value := range *from[i] {
			if !slices.Contains(*list, value) {
				*list = append(*list, value)
			}
		}
	}
}

// maxLookupSnapshotValues bounds each list copied into Vulnerability and
// Exploit records; the Software record keeps every value.
const maxLookupSnapshotValues = 64

// finalizeSoftware sorts the lists and, when an active observation authorized
// it, looks up vulnerabilities and exploits for the final record.
func finalizeSoftware(s *types.Software, lookup bool) {
	for _, list := range softwareLists(s) {
		slices.Sort(*list)
	}
	if !lookup || s.SourceName == "Passive WebTech" {
		return
	}
	snapshot := proto.Clone(s).(*types.Software)
	for _, list := range softwareLists(snapshot) {
		*list = (*list)[:min(len(*list), maxLookupSnapshotValues)]
	}
	vulnerability.VulnerabilitiesLookup(snapshot)
	exploit.ExploitsLookup(snapshot)
	s.VulnerabilityAssessment = snapshot.VulnerabilityAssessment
	s.HasKnownVulnerabilities = s.HasKnownVulnerabilities || snapshot.HasKnownVulnerabilities
}

// observationConfidence ranks an observation by the confidence flushSoftware
// will derive from its source.
func observationConfidence(s *types.Software) int {
	level := s.ConfidenceLevel
	if level == "" {
		level = determineConfidence(&types.Software{DetectionMethod: mapSourceNameToMethod(s.SourceName)})
	}
	switch level {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	}
	return 0
}
