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

package core

import (
	"sync/atomic"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

// ConversationInfo is wrapper structure for traffic sent over a Transport protocol
// to allow Transport agnostic decoding of data streams.
type ConversationInfo struct {
	ArtifactRangeStart, ArtifactRangeEnd int64 // Observed directional wire span; zero length means unavailable.
	TLSDecrypted                         bool
	Transport                            TransportProtocol
	Data                                 DataFragments
	Source                               FragmentSource
	ClientSource                         RangedFragmentSource
	ServerSource                         RangedFragmentSource
	LoadData                             func() error `json:"-"`
	StateBudget                          *StateBudget `json:"-"`
	// Owned by the decoder goroutine; source failures also fail its capture.
	FragmentError error
	// TCP directions in reassembly order; capture timestamps can run backwards.
	ClientData DataFragments
	ServerData DataFragments
	Ident      string
	// Immutable packetview scope shared by every packet in this conversation.
	NetworkScope        string
	ParentObservationID string
	// Transactions is shared by copies made after it is allocated.
	Transactions          *atomic.Uint32 `json:"-"`
	DatasetEvidence       bool
	EvidencePacketOrdinal uint64
	FirstClientPacket     time.Time
	FirstServerPacket     time.Time

	ClientIP   string
	ServerIP   string
	ClientPort int32
	ServerPort int32
	ClientMAC  string
	ServerMAC  string

	// True only when SYN, SYN-ACK and the acknowledging client ACK were observed.
	TCPHandshakeComplete bool
	// syn, syn-ack, service-port, or first-observed (roles unknown).
	TCPRoleSource    string
	TCPInitiatorIP   string
	TCPInitiatorPort int32

	// CommunityID is the Corelight Community ID v1 for this stream.
	// This provides a standardized flow identifier compatible with
	// Zeek, Suricata, and other network monitoring tools.
	// See: https://github.com/corelight/community-id-spec
	CommunityID string
}

func (c *ConversationInfo) ProtocolEvidence() *types.ProtocolEvidence {
	if c == nil || !c.DatasetEvidence {
		return nil
	}
	var transport uint32
	switch c.Transport {
	case TCP:
		transport = 6
	case UDP:
		transport = 17
	}
	availability := "capture-final"
	if c.EvidencePacketOrdinal != 0 {
		availability = "stream-packet"
	}
	return &types.ProtocolEvidence{ParentObservationID: c.ParentObservationID, NetworkScope: c.NetworkScope, TransportProtocol: transport, Availability: availability, InputPacketOrdinal: c.EvidencePacketOrdinal}
}

// NextTransaction numbers the transactions observed on this conversation from 1.
func (c *ConversationInfo) NextTransaction() uint32 {
	if c.Transactions == nil {
		c.Transactions = new(atomic.Uint32)
	}
	return c.Transactions.Add(1)
}
