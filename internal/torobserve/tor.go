package torobserve

import (
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

var relayName = regexp.MustCompile(`(?i)^www[.][a-z2-7]{8,20}[.](?:com|net)$`)

// These legacy certificate characteristics are supporting evidence, not Tor validation.
func Candidate(c *types.TLSCertificate) bool {
	return c.CertificateSender == "server" && c.ChainIndex == 0 && !c.IsCA && !c.IsSelfSigned &&
		c.TCPObservation == "" && c.SubjectCommonName != c.IssuerCommonName &&
		len(c.SubjectAltNames) == 0 && len(c.SubjectOrganization) == 0 && len(c.IssuerOrganization) == 0 &&
		relayName.MatchString(c.SubjectCommonName) && relayName.MatchString(c.IssuerCommonName)
}

type key struct{ scope, client, server, cp, sp string }

type Observation struct {
	At     int64
	SHA256 string
}

type Index struct {
	mu           sync.RWMutex
	certificates map[key][]Observation
	count        int
	clients      map[clientKey][]int64
}

type clientKey struct{ scope, client, ja4 string }

var clientName = regexp.MustCompile(`(?i)^www[.][a-z2-7]{8,32}[.](com|net)[.]?$`)

func directEvidence(c *types.Connection) string {
	if slices.Contains(c.Applications, "TOR") {
		return "dpi"
	}
	if c.TorLikeCertificateSHA256 != "" {
		return "certificate"
	}
	return ""
}

// Seed records a corroborated TLS client profile. The index is capture-local
// and bounded; saturation leaves later candidates unclassified.
func (i *Index) Seed(c *types.Connection) {
	if i == nil || !c.TCPInitiatorObserved || c.SrcIP == "" || c.Ja4 == "" || !clientName.MatchString(c.Sni) || directEvidence(c) == "" {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	k := clientKey{c.NetworkScope, c.SrcIP, c.Ja4}
	if slices.Contains(i.clients[k], c.TimestampFirst) {
		return
	}
	if i.clients == nil {
		i.clients = make(map[clientKey][]int64)
	}
	if len(i.clients) >= 65536 || len(i.clients[k]) >= 64 {
		return
	}
	i.clients[k] = append(i.clients[k], c.TimestampFirst)
}

func (i *Index) NeedsCorrelation() bool {
	if i == nil {
		return false
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.count > 0 || len(i.clients) > 0
}

// Evidence retains direct evidence and qualifies cross-flow inference separately.
func (i *Index) Evidence(c *types.Connection) string {
	if direct := directEvidence(c); direct != "" {
		return direct
	}
	if i == nil || !c.TCPInitiatorObserved || c.Ja4 == "" || !clientName.MatchString(c.Sni) {
		return ""
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, at := range i.clients[clientKey{c.NetworkScope, c.SrcIP, c.Ja4}] {
		if c.TimestampFirst >= at-int64(30*time.Minute) && c.TimestampFirst <= at+int64(30*time.Minute) {
			return "client-ja4-sni"
		}
	}
	return ""
}

func (i *Index) Observe(scope string, cert *types.TLSCertificate) {
	if i == nil || cert.SrcIP == "" || cert.DstIP == "" || cert.SrcPort == 0 || cert.DstPort == 0 || !Candidate(cert) {
		return
	}
	k := key{scope, cert.DstIP, cert.SrcIP, strconv.Itoa(int(cert.DstPort)), strconv.Itoa(int(cert.SrcPort))}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.count >= 65536 {
		return
	}
	if i.certificates == nil {
		i.certificates = make(map[key][]Observation)
	}
	i.certificates[k] = append(i.certificates[k], Observation{cert.Timestamp, cert.SHA256Fingerprint})
	i.count++
}

func (i *Index) Match(c *types.Connection) string {
	if i == nil || c.TransportProto != "TCP" {
		return ""
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, k := range [...]key{
		{c.NetworkScope, c.SrcIP, c.DstIP, c.SrcPort, c.DstPort},
		{c.NetworkScope, c.DstIP, c.SrcIP, c.DstPort, c.SrcPort},
	} {
		var best Observation
		for _, o := range i.certificates[k] {
			if o.At >= c.TimestampFirst && o.At <= c.TimestampLast && (best.SHA256 == "" || o.At < best.At || o.At == best.At && o.SHA256 < best.SHA256) {
				best = o
			}
		}
		if best.SHA256 != "" {
			return best.SHA256
		}
	}
	return ""
}
