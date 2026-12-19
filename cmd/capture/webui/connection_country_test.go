package webui

import (
	"net/http/httptest"
	"testing"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// newCountryFixture geolocates each capture's peers: 10.0.0.2 (alpha) and
// 10.0.0.3 (beta) are in Brazil, 10.0.0.1 only in beta's view in the US.
func newCountryFixture(t *testing.T) *multiFixture {
	t.Helper()
	f := newMultiFixture(t)
	writeTimelineAuditFile(t, f.a, "Host", types.Type_NC_Host, []proto.Message{
		&types.Host{Addr: "10.0.0.1", NumPackets: 5},
		&types.Host{Addr: "10.0.0.2", NumPackets: 1, Geolocation: "BR (Rio de Janeiro)"},
	})
	writeTimelineAuditFile(t, f.b, "Host", types.Type_NC_Host, []proto.Message{
		&types.Host{Addr: "10.0.0.1", NumPackets: 7, Geolocation: "US"},
		&types.Host{Addr: "10.0.0.3", NumPackets: 2, Geolocation: "BR"},
	})
	return f
}

func connectionCount(t *testing.T, f *multiFixture, query string) (int, int) {
	t.Helper()
	w := get(t, f.h, "/api/connections?"+query)
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", query, w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	return len(body["connections"].([]any)), int(body["totalCount"].(float64))
}

func TestConnectionsCountryFilterSingleCapture(t *testing.T) {
	f := newCountryFixture(t)
	for query, want := range map[string][2]int{
		"scope=" + f.idA + "&country=BR":   {2, 2},
		"scope=" + f.idA + "&country=br":   {2, 2},
		"scope=" + f.idA + "&country=+BR+": {2, 2},
		"scope=" + f.idA + "&country=US":   {0, 0},
		"scope=" + f.idB + "&country=US":   {2, 2},
		"scope=" + f.idA + "&country=ZZ":   {0, 0},
		"country=BR&limit=1&offset=1":      {1, 2}, // the active capture
	} {
		if rows, total := connectionCount(t, f, query); rows != want[0] || total != want[1] {
			t.Fatalf("%s: rows=%d total=%d, want %v", query, rows, total, want)
		}
	}
	if w := get(t, f.h, "/api/connections?country=Brazil"); w.Code != 400 {
		t.Fatalf("country name: %d %s", w.Code, w.Body.String())
	}
}

func TestConnectionsCountryFilterMultiCapture(t *testing.T) {
	f := newCountryFixture(t)
	for _, scope := range []string{"scope=all", "scope=" + f.idA + "&scope=" + f.idB} {
		for country, want := range map[string]int{"BR": 4, "US": 2, "ZZ": 0} {
			rows, total := connectionCount(t, f, scope+"&country="+country)
			if rows != want || total != want {
				t.Fatalf("%s %s: rows=%d total=%d, want %d", scope, country, rows, total, want)
			}
		}
		rows, total := connectionCount(t, f, scope+"&country=BR&limit=1&offset=2")
		if rows != 1 || total != 4 {
			t.Fatalf("%s paged: rows=%d total=%d", scope, rows, total)
		}
		w := get(t, f.h, "/api/connections?"+scope+"&country=US")
		for _, row := range decodeBody(t, w)["connections"].([]any) {
			if ids := captureIDs(row.(map[string]any)); len(ids) != 1 || ids[0] != f.idB {
				t.Fatalf("US connection from %v", ids)
			}
		}
	}
}

func TestConnectionChartsCountryFilter(t *testing.T) {
	f := newCountryFixture(t)
	for country, want := range map[string]int{"": 2, "BR": 2, "US": 0} {
		w := httptest.NewRecorder()
		f.s.handleConnectionsTopByTraffic(w, httptest.NewRequest("GET", "/api/connections/top-by-traffic?country="+country, nil))
		if w.Code != 200 {
			t.Fatalf("%q: %d %s", country, w.Code, w.Body.String())
		}
		categories, _ := decodeBody(t, w)["categories"].([]any)
		if got := len(categories); got != want {
			t.Fatalf("%q: %d categories, want %d", country, got, want)
		}
	}
	w := httptest.NewRecorder()
	f.s.handleConnectionsProtocols(w, httptest.NewRequest("GET", "/api/connections/protocols?country=Brazil", nil))
	if w.Code != 400 {
		t.Fatalf("invalid country: %d", w.Code)
	}
}

func TestGeolocationCountry(t *testing.T) {
	for in, want := range map[string]string{"BR": "BR", "br (x)": "BR", "BRA": "", "": "", "1A": "", "US (New York)": "US"} {
		if got := geolocationCountry(in); got != want {
			t.Fatalf("%q = %q, want %q", in, got, want)
		}
	}
}
