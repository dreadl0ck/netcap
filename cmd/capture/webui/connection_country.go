package webui

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const hostCountryCacheSize = 8

type hostCountryEntry struct {
	size      int64
	modTime   time.Time
	byCountry map[string]map[string]bool
}

var hostCountryCache = struct {
	sync.Mutex
	entries map[string]hostCountryEntry
}{entries: make(map[string]hostCountryEntry)}

var errInvalidCountry = errors.New("country must be an ISO 3166-1 alpha-2 code")

// parseCountry normalises a country filter to an upper-case ISO code.
func parseCountry(value string) (string, error) {
	code := strings.ToUpper(strings.TrimSpace(value))
	if code == "" {
		return "", nil
	}
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", errInvalidCountry
	}
	return code, nil
}

// geolocationCountry returns the ISO code a Host geolocation starts with:
// "BR" or "BR (São Paulo)".
func geolocationCountry(geoloc string) string {
	if len(geoloc) < 2 || len(geoloc) > 2 && geoloc[2] != ' ' {
		return ""
	}
	code, err := parseCountry(geoloc[:2])
	if err != nil {
		return ""
	}
	return code
}

// countryAddresses lists the addresses whose Host record geolocates to
// country, the same records the overview map counts.
func countryAddresses(ctx context.Context, outDir, country string) (map[string]bool, error) {
	info, err := os.Stat(filepath.Join(outDir, "Host.ncap.gz"))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	hostCountryCache.Lock()
	entry, ok := hostCountryCache.entries[outDir]
	hostCountryCache.Unlock()
	if ok && entry.size == info.Size() && entry.modTime.Equal(info.ModTime()) {
		return entry.byCountry[country], nil
	}
	hosts, err := readHostTraffic(ctx, outDir)
	if err != nil {
		return nil, err
	}
	entry = hostCountryEntry{size: info.Size(), modTime: info.ModTime(), byCountry: make(map[string]map[string]bool)}
	for _, host := range hosts {
		if code := geolocationCountry(host.Geolocation); code != "" {
			if entry.byCountry[code] == nil {
				entry.byCountry[code] = make(map[string]bool)
			}
			entry.byCountry[code][host.Addr] = true
		}
	}
	hostCountryCache.Lock()
	if _, present := hostCountryCache.entries[outDir]; !present && len(hostCountryCache.entries) >= hostCountryCacheSize {
		for key := range hostCountryCache.entries {
			delete(hostCountryCache.entries, key)
			break
		}
	}
	hostCountryCache.entries[outDir] = entry
	hostCountryCache.Unlock()
	return entry.byCountry[country], nil
}

// applyCountryFilter resolves filter.country to addresses. It answers the
// request itself and returns false when it cannot.
func applyCountryFilter(w http.ResponseWriter, r *http.Request, outDir string, filter *connectionFilter) bool {
	if filter.country == "" {
		return true
	}
	addresses, err := countryAddresses(r.Context(), outDir, filter.country)
	if err != nil {
		if r.Context().Err() == nil {
			RespondJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read host geolocation"})
		}
		return false
	}
	if addresses == nil {
		addresses = map[string]bool{}
	}
	filter.countryAddrs = addresses
	return true
}

// countryChartRows narrows chart input to ?country= when the request has one.
func countryChartRows(w http.ResponseWriter, r *http.Request, outDir string, rows []ConnectionSummary) ([]ConnectionSummary, bool) {
	country, err := parseCountry(r.URL.Query().Get("country"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil, false
	}
	filter := connectionFilter{country: country}
	if !applyCountryFilter(w, r, outDir, &filter) {
		return nil, false
	}
	if country == "" {
		return rows, true
	}
	selected := make([]ConnectionSummary, 0)
	for _, row := range rows {
		if filter.matchCountry(row) {
			selected = append(selected, row)
		}
	}
	return selected, true
}

func (f connectionFilter) matchCountry(row ConnectionSummary) bool {
	return f.country == "" || f.countryAddrs[row.SrcIP] || f.countryAddrs[row.DstIP]
}
