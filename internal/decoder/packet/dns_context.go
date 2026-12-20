package packet

import (
	"github.com/dreadl0ck/netcap/internal/dnscontext"
	"github.com/dreadl0ck/netcap/types"
)

var dnsTracker *dnscontext.Tracker

// SetDNSContextTracker installs the capture-run DNS tracker used at snapshot write.
func SetDNSContextTracker(t *dnscontext.Tracker) {
	dnsTracker = t
}

func applyDNSSnapshot(co *types.Connection, stamp dnscontext.Snapshot) {
	co.DNSResolvedName, co.DNSResolvedAt, co.DNSResolutionState = stamp.Name, stamp.AnsweredAt, stamp.State
	co.DNSContext = dnscontext.ContextRecord(stamp)
}

func refreshDNSContext(record *types.Connection, clientIP string, decoder *Decoder) {
	if dnsTracker == nil || record == nil || record.DNSContext == nil {
		return
	}
	at, ordinal := record.TimestampLast, uint64(0)
	if record.Activity != nil {
		ordinal = record.Activity.LastPacketOrdinal
	}
	if decoder != nil && decoder.Checkpoint != nil {
		if decoder.Checkpoint.SnapshotAtNS > 0 {
			at = decoder.Checkpoint.SnapshotAtNS
		}
		if decoder.Checkpoint.AvailableInputPacketOrdinal > 0 {
			ordinal = decoder.Checkpoint.AvailableInputPacketOrdinal
		}
	} else if clock, latest := dnsTracker.Clock(); clock > 0 {
		at, ordinal = clock, latest
	}
	host := clientIP
	if host == "" {
		host = record.SrcIP
	}
	record.DNSContext.NXDomainHost300S = dnsTracker.NXDomainCount(record.NetworkScope, host, at, ordinal)
}
