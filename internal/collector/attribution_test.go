package collector

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/evidencelink"
	"github.com/dreadl0ck/netcap/types"
)

// A reused 5-tuple yields two observations. Every verified link must name the
// observation that carried the record, whatever the worker count.
func TestAttributionNeverVerifiesTheWrongObservation(t *testing.T) {
	b, input := newBookCapture(t)
	for i, path := range []string{"/gen0", "/gen1"} {
		reusedTuple(b, uint32(1000+100000*i), "GET "+path+" HTTP/1.1\r\nHost: lab.invalid\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}
	query := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'l', 'a', 'b', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}
	b.udp("192.0.2.10", "198.51.100.53", 48000, 53, query)
	response := append(append([]byte(nil), query...), 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 20)
	response[2], response[3], response[7] = 0x81, 0x80, 1
	b.udp("198.51.100.53", "192.0.2.10", 53, 48000, response)
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprint(workers), func(t *testing.T) {
			out := runBookCase(t, input, workers, false)
			connections := bookRecords(t, out, "Connection", func() *types.Connection { return new(types.Connection) })
			var generations []*types.Connection
			for _, c := range connections {
				if c.DstPort == "80" || c.SrcPort == "80" {
					generations = append(generations, c)
				}
			}
			slices.SortFunc(generations, func(a, b *types.Connection) int { return int(a.TimestampFirst - b.TimestampFirst) })
			if len(generations) != 2 || generations[0].ObservationID == generations[1].ObservationID || generations[0].TimestampLast >= generations[1].TimestampFirst {
				t.Fatalf("want two disjoint generations, got %d", len(generations))
			}
			index, err := evidencelink.Build(out, evidencelink.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			https := bookRecords(t, out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
			if len(https) != 2 {
				t.Fatalf("HTTP records %d", len(https))
			}
			for ordinal, h := range https {
				result, err := index.Related("HTTP", int64(ordinal))
				if err != nil {
					t.Fatal(err)
				}
				want := generations[0].ObservationID
				if strings.Contains(h.URL, "gen1") {
					want = generations[1].ObservationID
				}
				if result.Session == nil || result.Session.ObservationID != want {
					t.Fatalf("%s linked to %+v, want %s", h.URL, result.Session, want)
				}
			}
			report, err := index.Summaries(out)
			if err != nil {
				t.Fatal(err)
			}
			owned := map[string]*evidencelink.ProtocolSummary{}
			for _, s := range report.Observations {
				owned[s.ObservationID] = s
			}
			for _, g := range generations {
				h := owned[g.ObservationID]
				if h == nil || h.HTTP == nil || h.HTTP.Transactions != 1 || h.HTTP.Methods["GET"] != 1 || h.HTTP.StatusClasses["2xx"] != 1 || h.HTTP.ResponseBytes != 2 {
					t.Fatalf("generation summary %+v", h)
				}
			}
			var dns *evidencelink.DNSSummary
			for _, s := range report.Observations {
				if s.DNS != nil {
					dns = s.DNS
				}
			}
			if dns == nil || dns.Queries != 1 || dns.Responses != 1 || len(report.Unattributed) != 0 {
				t.Fatalf("DNS summary %+v unattributed %v", dns, report.Unattributed)
			}
			coverage := index.Coverage()
			if c := coverage.Types["HTTP"]; c == nil || c.Verified != 2 || c.Ambiguous != 0 || c.Unmatched != 0 {
				t.Fatalf("HTTP coverage %+v", c)
			}
		})
	}
}

// reusedTuple runs one HTTP exchange on 192.0.2.10:40000 -> 192.0.2.20:80
// with the given client ISN.
func reusedTuple(b *bookCapture, isn uint32, request, response string) {
	const client, server = "192.0.2.10", "192.0.2.20"
	seq, ack := isn, uint32(5000)+isn
	send := func(fromServer, syn, fin bool, payload string) {
		s, d, sp, dp, sq, aq := client, server, layers.TCPPort(40000), layers.TCPPort(80), seq, ack
		if fromServer {
			s, d, sp, dp, sq, aq = server, client, 80, 40000, ack, seq
		}
		b.packet(s, d, &layers.TCP{SrcPort: sp, DstPort: dp, Seq: sq, Ack: aq, SYN: syn, FIN: fin, ACK: !syn || fromServer, PSH: payload != "", Window: 65535}, payload, false)
		n := uint32(len(payload))
		if syn || fin {
			n++
		}
		if fromServer {
			ack += n
		} else {
			seq += n
		}
	}
	send(false, true, false, "")
	send(true, true, false, "")
	send(false, false, false, "")
	send(false, false, false, request)
	send(true, false, false, response)
	send(false, false, true, "")
	send(true, false, true, "")
	send(false, false, false, "")
}
