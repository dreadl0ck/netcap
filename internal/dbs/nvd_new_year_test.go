package dbs

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// feed is what the simulated NVD has for one year.
type feed struct {
	status, entries int
	age             time.Duration
}

func (f feed) body(year int, now time.Time) []byte {
	var entries []string
	for i := range f.entries {
		entries = append(entries, fmt.Sprintf(`{"cve":{"id":"CVE-%d-%04d","published":"%d-01-01T00:00:00.000","lastModified":"%d-01-01T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"fixture"}],
			"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*","matchCriteriaId":"A"}]}]}]}}`, year, 1000+i, year, year))
	}
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	fmt.Fprintf(gz, `{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"format":"NVD_CVE","version":"2.0","timestamp":%q,"vulnerabilities":[%s]}`,
		f.entries, f.entries, now.Add(-f.age).UTC().Format("2006-01-02T15:04:05.000"), strings.Join(entries, ","))
	gz.Close()
	return b.Bytes()
}

// publishAt runs the nightly steps, from download to archive, on some day.
func publishAt(t *testing.T, now time.Time, special map[int]feed) (*DBMetadata, error) {
	t.Helper()
	t.Setenv("NC_DBS_APPROVALS", "")
	t.Setenv("NC_DBS_SKIP_SOURCES", "netapi-top1m.csv")
	t.Setenv("NC_DBS_SOURCE_TIMEOUT", "300ms")
	month := time.Now().UTC().Format("2006-01")
	city, asn := dbipPayload(t, "city", month), dbipPayload(t, "asn", month)
	oldClient, oldClock := http.DefaultClient, clock
	defer func() { http.DefaultClient, clock = oldClient, oldClock }()
	clock = func() time.Time { return now }
	http.DefaultClient = &http.Client{Transport: v3RoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, status := []byte("synthetic static fixture"), 200
		if m := regexp.MustCompile(`nvdcve-2\.0-(\d+)\.json\.gz`).FindStringSubmatch(r.URL.Path); m != nil {
			year, _ := strconv.Atoi(m[1])
			f, ok := special[year]
			if !ok {
				f = feed{status: 200, entries: 2}
			}
			body, status = f.body(year, now), f.status
		} else if strings.HasSuffix(r.URL.Path, "/hasshdb") {
			body = []byte("004238f88dc63904baf2d5cf128db12f SSH-2.0-fixture (100)\n")
		} else if strings.Contains(r.URL.Path, "dbip-city-") {
			body = city
		} else if strings.Contains(r.URL.Path, "dbip-asn-") {
			body = asn
		}
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header), Request: r}, nil
	})}
	root := t.TempDir()
	dir, err := BuildCandidate(root, 2002)
	if err != nil {
		return nil, err
	}
	var c Candidate
	if err := readJSON(filepath.Join(dir, CandidateFile), &c); err != nil {
		t.Fatal(err)
	}
	policy := SourcePolicy{Format: "netcap-source-policy/v1", ExpiresAt: time.Now().Add(time.Hour).Unix(), MinimumNVDCount: 1, MaximumCurrentFeedAge: 48 * 3600}
	grant := "Synthetic grant for a synthetic fixture."
	for i := range c.Sources {
		s := &c.Sources[i]
		// Files carry the real time; the feeds were fetched on the day of the test.
		s.Revision = regexp.MustCompile(`"acquired_at":"[^"]+"`).ReplaceAllString(s.Revision, `"acquired_at":"`+now.UTC().Format(time.RFC3339Nano)+`"`)
		e := *s
		e.GrantOrigin, e.GrantRevision, e.GrantText, e.GrantSHA256, e.NoticeText = "https://example.test/grant", "1", grant, digest([]byte(grant)), "Synthetic notice."
		rule := SourceRule{Evidence: e}
		for _, f := range c.Files {
			if f.Source == s.ID {
				rule.Files = append(rule.Files, f.Path)
			}
		}
		policy.Rules = append(policy.Rules, rule)
	}
	if err := atomicJSON(filepath.Join(dir, CandidateFile), c); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(policy)
	path, registry := filepath.Join(root, "policy.json"), filepath.Join(root, "registry.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApproveCandidate(dir, path, digest(b), registry, 0); err != nil {
		return nil, err
	}
	pin, _, err := hashFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	return PackV3WithRegistry(dir, t.TempDir(), registry, pin)
}

// The NVD opens the feed of a new year some days late. Without it no update could be
// published, and after three days clients would refuse the last one.
func TestNightlyPublicationInJanuary(t *testing.T) {
	january, february := time.Date(2027, 1, 1, 0, 40, 0, 0, time.UTC), time.Date(2027, 2, 1, 0, 40, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		now     time.Time
		feeds   map[int]feed
		endYear int
		refused string
	}{
		"no feed yet":               {january, map[int]feed{2027: {status: 404}}, 2026, ""},
		"an empty feed":             {january, map[int]feed{2027: {status: 200}}, 2026, ""},
		"the first entries":         {january, nil, 2027, ""},
		"the NVD is down":           {january, map[int]feed{2027: {status: 503}}, 0, "required NVD year 2027"},
		"last year is missing":      {january, map[int]feed{2026: {status: 404}, 2027: {status: 404}}, 0, "required NVD year 2026"},
		"last year is out of date":  {january, map[int]feed{2027: {status: 404}, 2026: {status: 200, entries: 2, age: 72 * time.Hour}}, 0, "exceeds policy age"},
		"no feed in February":       {february, map[int]feed{2027: {status: 404}}, 0, "required NVD year 2027"},
		"an empty feed in February": {february, map[int]feed{2027: {status: 200}}, 0, "empty required NVD year 2027"},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := publishAt(t, c.now, c.feeds)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("want a refusal with %q, got %v %v", c.refused, m, err)
				}
				return
			}
			if err != nil || m.NVDStartYear != 2002 || m.NVDEndYear != c.endYear {
				t.Fatalf("want feeds through %d, got %+v %v", c.endYear, m, err)
			}
		})
	}
}
