package reassembly

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Stream is implemented by the caller to handle incoming reassembled
// TCP data.  Callers create a streamFactory, then StreamPool uses
// it to create a new Stream for every TCP stream.
//
// assembly will, in order:
//  1. Create the stream via streamFactory.New
//  2. Call ReassembledSG 0 or more times, passing in reassembled TCP data in order
//  3. Call ReassemblyComplete one time, after which the stream is dereferenced by assembly.
type Stream interface {
	// Accept tells whether the TCP packet should be accepted, start could be modified to force a start even if no SYN have been seen
	Accept(tcp *layers.TCP, dir TCPFlowDirection, nextSeq Sequence) bool

	// ReassembledSG is called zero or more times.
	// ScatterGather is reused after each Reassembled call,
	// so it's important to copy anything you need out of it,
	// especially bytes (or use KeepFrom())
	ReassembledSG(sg ScatterGather, ac AssemblerContext)

	// ReassemblyComplete is called when assembly decides there is
	// no more data for this Stream, either because a FIN or RST packet
	// was seen, or because the stream has timed out without any new
	// packet data (due to a call to FlushCloseOlderThan).
	// It should return true if the connection should be removed from the pool
	// It can return false if it want to see subsequent packets with Accept(), e.g. to
	// see FIN-ACK, for deeper state-machine analysis.
	ReassemblyComplete(ac AssemblerContext, firstFlow gopacket.Flow, reason string) bool
}

// PostCloseObserver retains wire observations until idle expiry/EOF. Such bytes
// are not proof of endpoint delivery; their context carries TCPObservation().
type PostCloseObserver interface {
	ObservePostClose() bool
}

type observationContext struct {
	AssemblerContext
	reason string
}

func (c *observationContext) TCPObservation() string { return c.reason }

func (c *observationContext) ObservationParent() (string, string) {
	if original, ok := c.AssemblerContext.(interface{ ObservationParent() (string, string) }); ok {
		return original.ObservationParent()
	}
	return "", ""
}

func (c *observationContext) GetLinkFlow() gopacket.Flow {
	if original, ok := c.AssemblerContext.(interface{ GetLinkFlow() gopacket.Flow }); ok {
		return original.GetLinkFlow()
	}
	return gopacket.Flow{}
}

// streamFactory is used by assembly to create a new stream for each
// new TCP session.
type streamFactory interface {
	// New should return a new stream for the given TCP key.
	New(netFlow, tcpFlow gopacket.Flow, ac AssemblerContext) Stream
}
