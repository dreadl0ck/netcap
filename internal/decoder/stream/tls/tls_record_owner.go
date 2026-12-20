package tls

import (
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	"github.com/dreadl0ck/netcap/internal/packetview"
)

// noteCurrent applies the fragment currently being framed. An empty parent, or
// two fragments with different parents, leaves the record unowned. The
// availability ordinal is the latest fragment that contributed to the record.
func (f *tlsRecordFramer) noteCurrent() {
	if f.availableOrdinal < f.fragmentOrdinal {
		f.availableOrdinal = f.fragmentOrdinal
	}
	if f.ownerLost || !f.fragmentOwned {
		return
	}
	if f.fragmentParent == "" {
		f.ownerLost = true
		f.owner = ""
		return
	}
	if f.owner == "" {
		f.owner, f.ownerScope = f.fragmentParent, f.fragmentScope
		return
	}
	if f.owner != f.fragmentParent || f.ownerScope != f.fragmentScope {
		f.ownerLost = true
		f.owner = ""
	}
}

func (f *tlsRecordFramer) stampOwner() {
	if f.record == nil {
		return
	}
	f.record.ParentObservationID = f.owner
	f.record.AvailableInputPacketOrdinal = f.availableOrdinal
}

func streamOwner(d *core.StreamData) (string, string, bool) {
	if d == nil || d.Context() == nil {
		return "", "", false
	}
	owner, ok := d.Context().(interface{ ObservationParent() (string, string) })
	if !ok {
		return "", "", false
	}
	parent, scope := owner.ObservationParent()
	return parent, scope, true
}

func streamOrdinal(d *core.StreamData) uint64 {
	if d == nil {
		return 0
	}
	if d.Context() != nil {
		if numbered, ok := d.Context().(interface{ InputOrdinal() uint64 }); ok && numbered.InputOrdinal() != 0 {
			return numbered.InputOrdinal()
		}
	}
	context := packetview.FromCapture(d.CaptureInfo())
	if context == nil {
		return 0
	}
	var ordinal uint64
	for _, ref := range context.Packets {
		if ref != nil && ref.Ordinal > ordinal {
			ordinal = ref.Ordinal
		}
	}
	return ordinal
}
