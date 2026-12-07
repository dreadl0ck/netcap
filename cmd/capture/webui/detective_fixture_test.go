//go:build !appstore

package webui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestServeDetectiveCatalogue(t *testing.T) {
	run, revision := os.Getenv("NETCAP_DETECTIVE_RUN"), os.Getenv("NETCAP_DETECTIVE_REVISION")
	if run == "" {
		t.Skip("requires an owned Detective run")
	}
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(run) || !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(revision) {
		t.Fatal("invalid fixture pins")
	}
	profile, audit := os.Getenv("NETCAP_DETECTIVE_PROFILE"), os.Getenv("NETCAP_DETECTIVE_AUDIT")
	listen := os.Getenv("NETCAP_DETECTIVE_LISTEN")
	isolateBrowserFixture(t)
	dir := t.TempDir()
	login, landing, record := "/login", "/service-signatures", ""
	// Extracted files are stored by content hash; this one is the 24-byte hello.txt.
	const payloadSHA = "51e75b08a1c9ef9edcd25fc212e86142aec31d2bc5349937f9968f3d2cbefa85"
	const payload = "text/plain/" + payloadSHA + ".txt"
	if profile == "http-file" {
		// Audit files embed their decode time and source path, so they are checked
		// by content (one /hello.txt exchange decoded from http-file.pcap), not bytes.
		for name, want := range map[string][]string{"HTTP.ncap.gz": {"http-file.pcap", "/hello.txt"}, "File.ncap.gz": {"http-file.pcap", "hello.txt", payloadSHA}, "files/" + payload: nil} {
			data, err := os.ReadFile(filepath.Join(audit, name))
			if err != nil {
				t.Fatal(err)
			}
			if want == nil {
				if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != payloadSHA {
					t.Fatal("wrong HTTP fixture payload")
				}
			} else if !auditMentions(data, want) {
				t.Fatalf("%s is not the http-file.pcap decode", name)
			}
			dst := filepath.Join(dir, name)
			if err = os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(dst, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		login, landing = "/login/http-file", "/http"
	} else if profile == "switch-captures" {
		login, landing, record = "/login/switch-captures", "/records", "DHCPv4"
	} else if profile != "" {
		pins := map[string][]string{
			"dns-retry": {"DNS", "b8d77820495831a0ce31edb16280b10e00f80139ce2a45ee1b522e8bbf093d00", "0470ec44ce93b902f02a79a721c75bd61fc0327f91a29db5ff0d74cb4f450af6"},
			"tls-hello": {"TLSClientHello", "a77b35932436439b73badd168c5ee1ead69d59fdb97381fd7ec1b03097055724", "1f9f02ffeb97e172d5452fe71108e32f81efe282b5e71a00b109eaf76e029e08"},
		}
		pin, ok := pins[profile]
		if !ok {
			t.Fatal("unknown offline profile")
		}
		data, err := os.ReadFile(audit)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(data)
		if !slices.Contains(pin[1:], hex.EncodeToString(digest[:])) {
			t.Fatal("wrong offline audit digest")
		}
		record = pin[0]
		if err := os.WriteFile(filepath.Join(dir, record+".ncap.gz"), data, 0600); err != nil {
			t.Fatal(err)
		}
		login, landing = "/login/"+profile, "/records"
	}
	if listen == "" {
		listen = "127.0.0.1:42250"
	}
	if host, port, err := net.SplitHostPort(listen); err != nil || host != "127.0.0.1" || port == "" {
		t.Fatal("NETCAP_DETECTIVE_LISTEN must be 127.0.0.1:PORT")
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var core *Server
	if profile == "switch-captures" {
		core = completedSwitchFixture(t, audit, dir)
	} else {
		core = NewServer("127.0.0.1:0", dir, nil, "", false, false, false, nil, nil, false)
	}
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	defer core.Stop(context.Background())
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	session := hex.EncodeToString(key[:])
	token := core.LocalAccessToken()
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	assets := regexp.MustCompile(`^/(assets|static/fonts/noto-sans-sc)/[A-Za-z0-9._-]+\.(js|css|woff2)$`)
	reads := map[string]bool{"/api/alerts/stats": true, "/api/files/input": true, "/api/menu-counts": true, "/api/service-signatures": true, "/api/service-signatures/status": true, "/api/status": true, "/api/version": true, "/logo.png": true, "/service-signatures": true}
	if profile == "http-file" {
		for _, path := range []string{"/http", "/files", "/api/http", "/api/files/audit", "/api/extracted-files", "/api/extracted-files/download/" + payload} {
			reads[path] = true
		}
	}
	if record != "" {
		if profile == "switch-captures" {
			reads["/api/dbs/status"] = true
		}
		reads[landing] = true
		reads["/api/files/audit"] = true
		for _, suffix := range []string{"fields", "stream", "values"} {
			reads["/api/audit/"+record+"/"+suffix] = true
			if profile == "switch-captures" {
				reads["/api/audit/ARP/"+suffix] = true
			}
		}
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Deployment-Version", run)
		w.Header().Set("X-Source-Commit", revision)
		queryRecord := record
		if profile == "switch-captures" && r.URL.Path == "/api/audit/ARP/stream" {
			queryRecord = "ARP"
		}
		selection := profile == "switch-captures" && r.Method == "POST" && r.URL.Path == "/api/set-directory" &&
			(r.URL.RawQuery == "" || r.URL.RawQuery == "locale=en" || r.URL.RawQuery == "locale=en-US")
		if r.URL.RawQuery != "" && !selection && !allowedFixtureQuery(r, reads, queryRecord) {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == login:
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<!doctype html><form action="/session" method="post"><label>Email<input type="email" name="email"></label><label>Password<input type="password" name="password"></label><button type="submit">Sign in</button></form>`)
			return
		case r.Method == "POST" && r.URL.Path == "/session":
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			if r.ParseForm() != nil || r.PostForm.Get("email") != "reader@netcap.invalid" || r.PostForm.Get("password") != "local-catalogue-only" {
				http.Error(w, "Invalid fixture account", 401)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "fixture", Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, landing, 303)
			return
		}
		if r.Method != "GET" && !selection {
			w.WriteHeader(405)
			return
		}
		cookie, err := r.Cookie("fixture")
		publicAsset := assets.MatchString(r.URL.Path) || r.URL.Path == "/logo.png"
		if !publicAsset && (err != nil || cookie.Value != session) {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/identity" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"email": "reader@netcap.invalid", "tenant": "catalogue", "role": "reader"})
			return
		}
		checksum := profile == "http-file" && r.URL.Path == "/fixture-file-checksum" && r.URL.RawQuery == ""
		if !selection && !checksum && !reads[r.URL.Path] && !assets.MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		uri := r.URL.RequestURI()
		if checksum {
			uri = "/api/extracted-files/download/" + url.PathEscape(payload)
		}
		var body io.Reader
		if selection {
			var input struct {
				InputFile string `json:"inputFile"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
			dec.DisallowUnknownFields()
			if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || (input.InputFile != filepath.Join(dir, "dhcp.pcap") && input.InputFile != filepath.Join(dir, "arp.pcap")) {
				http.Error(w, "select an owned completed capture", 400)
				return
			}
			b, _ := json.Marshal(input)
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, core.GetURL()+uri, body)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if selection {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer res.Body.Close()
		if checksum {
			data, err := io.ReadAll(io.LimitReader(res.Body, 25))
			if res.StatusCode != 200 || err != nil || len(data) != 24 {
				http.Error(w, "Fixture payload unavailable", 502)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><h1>Extracted hello.txt</h1><p>%d bytes</p><p>SHA-256: %x</p>", len(data), sha256.Sum256(data))
			return
		}
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			w.WriteHeader(502)
			return
		}
		w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
		if profile == "http-file" && r.URL.Path == "/api/extracted-files/download/"+payload {
			w.Header().Set("Content-Disposition", `attachment; filename="hello.txt"`)
		}
		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
		if profile == "http-file" && (r.URL.Path == "/files" || r.URL.Path == "/http") && strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
			io.WriteString(w, `<a href="/fixture-file-checksum">Fixture extracted file checksum</a>`)
		}
	})}
	if !strings.HasPrefix(core.GetURL(), "http://127.0.0.1:") {
		t.Fatal("expected owned loopback Core")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	for path, status := range map[string]int{"/identity": 401, landing: 401, "/api/service-signatures": 401, "/logo.png": 200} {
		res, err := client.Get("http://" + l.Addr().String() + path)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != status {
			server.Close()
			t.Fatalf("anonymous %s: got %d, want %d", path, res.StatusCode, status)
		}
	}
	select {
	case <-ctx.Done():
	case err := <-done:
		t.Fatal(err)
	}
	server.Close()
}

// auditMentions reports whether a small gzipped audit file contains every marker.
func auditMentions(data []byte, markers []string) bool {
	if len(data) > 64<<10 {
		return false
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 1<<20))
	if err != nil {
		return false
	}
	for _, m := range markers {
		if !bytes.Contains(raw, []byte(m)) {
			return false
		}
	}
	return true
}

func allowedFixtureQuery(r *http.Request, reads map[string]bool, record string) bool {
	if r.Method != "GET" || !reads[r.URL.Path] || !strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	for k, v := range q {
		if len(v) != 1 {
			return false
		}
		if k == "locale" && (v[0] == "en" || v[0] == "en-US") {
			continue
		}
		if record != "" && r.URL.Path == "/api/audit/"+record+"/stream" && (k == "limit" || k == "offset") {
			n, err := strconv.Atoi(v[0])
			if err == nil && n >= 0 && n <= 1000 {
				continue
			}
		}
		return false
	}
	return true
}
