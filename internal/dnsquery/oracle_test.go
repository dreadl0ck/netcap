package dnsquery

type oracleHostTracker struct {
	events     []hostEvent
	limit      int
	incomplete bool
}

func newOracleHost(limit int) *oracleHostTracker {
	return &oracleHostTracker{limit: limit}
}

func (t *oracleHostTracker) Observe(scope, host, name string, at int64, ordinal uint64) {
	if host == "" {
		return
	}
	lex := AnalyzeName(name)
	if lex.Subdomain == "" || lex.BaseDomain == "" {
		return
	}
	if len(t.events) >= t.limit {
		t.events = append([]hostEvent(nil), t.events[1:]...)
		t.incomplete = true
	}
	t.events = append(t.events, hostEvent{at: at, ordinal: ordinal, scope: scope, host: host, base: lex.BaseDomain, subdomain: lex.Subdomain})
}

func (t *oracleHostTracker) UniqueSubdomains(scope, host, base string, at int64, ordinal uint64) uint32 {
	if host == "" || base == "" {
		return 0
	}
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
