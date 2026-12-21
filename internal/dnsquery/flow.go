package dnsquery

import (
	"sync"
)

const (
	WindowNS  int64 = 300e9
	MaxEvents       = 65536
)

// FlowState is per-connection DNS query evidence admitted so far.
type FlowState struct {
	Present       bool
	Last          Lexical
	QueryCount    uint32
	ResponseCount uint32
	NXDomain      uint32
	TXT           bool
	NULL          bool
	CNAME         bool
	ANY           bool
	QueryBytes    int64
	ResponseBytes int64
	qnames        map[string]struct{}
	subs          map[string]struct{}
}

func (s *FlowState) ensure() {
	if s.qnames == nil {
		s.qnames = map[string]struct{}{}
		s.subs = map[string]struct{}{}
	}
}

// ObserveQuery records one DNS question on this flow.
func (s *FlowState) ObserveQuery(name string, qtype uint16, size int) {
	s.ensure()
	s.Present = true
	s.QueryCount++
	s.QueryBytes += int64(size)
	lex := AnalyzeName(name)
	s.Last = lex
	if lex.Name != "" {
		s.qnames[stringsToLower(lex.Name)] = struct{}{}
	}
	if lex.Subdomain != "" {
		s.subs[lex.Subdomain] = struct{}{}
	}
	switch qtype {
	case 16:
		s.TXT = true
	case 10:
		s.NULL = true
	case 5:
		s.CNAME = true
	case 255:
		s.ANY = true
	}
}

// ObserveResponse records one DNS response on this flow.
func (s *FlowState) ObserveResponse(rcode uint16, size int) {
	s.Present = true
	s.ResponseCount++
	s.ResponseBytes += int64(size)
	if rcode == 3 {
		s.NXDomain++
	}
}

func stringsToLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// Summary is the Connection-facing DNS query snapshot.
type Summary struct {
	Present                 bool
	QNameEntropy            float64
	SubdomainEntropy        float64
	MaxLabelLen             uint32
	MeanLabelLen            float64
	LabelCount              uint32
	DigitRatio              float64
	HexRatio                float64
	UpperRatio              float64
	ConsonantRatio          float64
	UniqueQNames            uint32
	UniqueSubdomains        uint32
	SubdomainRatio          float64
	HostUniqueSubdomains300 uint32
	TXT                     bool
	NULL                    bool
	CNAME                   bool
	ANY                     bool
	NXDomainRate            float64
	QueryLenMean            float64
	LenAsymmetry            float64
	QueryCount              uint32
	ResponseCount           uint32
	BaseDomain              string
}

func (s *FlowState) Snapshot() Summary {
	if s == nil || !s.Present {
		return Summary{}
	}
	out := Summary{
		Present:          true,
		QNameEntropy:     s.Last.QNameEntropy,
		SubdomainEntropy: s.Last.SubdomainEntropy,
		MaxLabelLen:      s.Last.MaxLabelLen,
		MeanLabelLen:     s.Last.MeanLabelLen,
		LabelCount:       s.Last.LabelCount,
		DigitRatio:       s.Last.DigitRatio,
		HexRatio:         s.Last.HexRatio,
		UpperRatio:       s.Last.UpperRatio,
		ConsonantRatio:   s.Last.ConsonantRatio,
		UniqueQNames:     uint32(len(s.qnames)),
		UniqueSubdomains: uint32(len(s.subs)),
		TXT:              s.TXT,
		NULL:             s.NULL,
		CNAME:            s.CNAME,
		ANY:              s.ANY,
		QueryCount:       s.QueryCount,
		ResponseCount:    s.ResponseCount,
		LenAsymmetry:     Asymmetry(s.QueryBytes, s.ResponseBytes),
		BaseDomain:       s.Last.BaseDomain,
	}
	if s.QueryCount > 0 {
		out.SubdomainRatio = float64(len(s.subs)) / float64(s.QueryCount)
		out.QueryLenMean = float64(s.QueryBytes) / float64(s.QueryCount)
		out.NXDomainRate = float64(s.NXDomain) / float64(s.QueryCount)
	}
	if s.ResponseCount > 0 && s.QueryCount == 0 {
		out.NXDomainRate = float64(s.NXDomain) / float64(s.ResponseCount)
	}
	return out
}

type hostEvent struct {
	at        int64
	ordinal   uint64
	scope     string
	host      string
	base      string
	subdomain string
}

// HostTracker counts causal unique subdomains per source host and base domain.
type HostTracker struct {
	mu         sync.Mutex
	events     []hostEvent
	limit      int
	incomplete bool
}

func NewHostTracker() *HostTracker {
	return &HostTracker{limit: MaxEvents}
}

func (t *HostTracker) Observe(scope, host, name string, at int64, ordinal uint64) {
	if t == nil || host == "" {
		return
	}
	lex := AnalyzeName(name)
	if lex.Subdomain == "" || lex.BaseDomain == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.events) >= t.limit {
		t.events = append([]hostEvent(nil), t.events[1:]...)
		t.incomplete = true
	}
	t.events = append(t.events, hostEvent{at: at, ordinal: ordinal, scope: scope, host: host, base: lex.BaseDomain, subdomain: lex.Subdomain})
}

func (t *HostTracker) UniqueSubdomains(scope, host, base string, at int64, ordinal uint64) uint32 {
	if t == nil || host == "" || base == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := map[string]struct{}{}
	windowStart := at - WindowNS
	for _, ev := range t.events {
		if ev.scope != scope || ev.host != host || ev.base != base {
			continue
		}
		if ev.at > at || ev.at <= windowStart {
			continue
		}
		if ordinal > 0 && ev.ordinal > ordinal {
			continue
		}
		seen[ev.subdomain] = struct{}{}
	}
	return uint32(len(seen))
}
