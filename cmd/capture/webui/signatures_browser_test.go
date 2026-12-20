//go:build !appstore

package webui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSignatureIndexBrowser(t *testing.T) {
	if os.Getenv("NETCAP_SIGNATURE_BROWSER") != "1" {
		t.Skip("requires built frontend and Playwright Chromium; enable NETCAP_SIGNATURE_BROWSER=1")
	}
	isolateBrowserFixture(t)
	qualifyPassiveBrowser(t, t.TempDir(), "qualify-signature-index.mjs")
}

func TestOfflineTLSBrowser(t *testing.T) {
	fixture := os.Getenv("NETCAP_TLS_BROWSER_FIXTURE")
	if fixture == "" {
		t.Skip("requires the verified synthetic TLS audit fixture")
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	const auditPin = "a77b35932436439b73badd168c5ee1ead69d59fdb97381fd7ec1b03097055724"
	if fmt.Sprintf("%x", sha256.Sum256(data)) != auditPin {
		t.Fatal("TLS audit fixture differs from the verified offline decode")
	}
	isolateBrowserFixture(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "TLSClientHello.ncap.gz"), data, 0600); err != nil {
		t.Fatal(err)
	}
	qualifyPassiveBrowser(t, dir, "qualify-offline-tls.mjs")
}

func TestOfflineDNSBrowser(t *testing.T) {
	fixture := os.Getenv("NETCAP_DNS_BROWSER_FIXTURE")
	if fixture == "" {
		t.Skip("requires the verified synthetic DNS audit fixture")
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != "b8d77820495831a0ce31edb16280b10e00f80139ce2a45ee1b522e8bbf093d00" {
		t.Fatal("DNS audit fixture differs from the verified offline decode")
	}
	isolateBrowserFixture(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "DNS.ncap.gz"), data, 0600); err != nil {
		t.Fatal(err)
	}
	qualifyPassiveBrowser(t, dir, "qualify-offline-dns.mjs")
}

func TestOfflineHTTPFileBrowser(t *testing.T) {
	fixture := os.Getenv("NETCAP_HTTP_BROWSER_FIXTURE")
	if fixture == "" {
		t.Skip("requires the verified synthetic HTTP and File audit fixture")
	}
	isolateBrowserFixture(t)
	dir := t.TempDir()
	const payload = "files/text/plain/51e75b08a1c9ef9edcd25fc212e86142aec31d2bc5349937f9968f3d2cbefa85.txt"
	for name, want := range map[string][]string{"HTTP.ncap.gz": {"http-file.pcap", "/hello.txt"}, "File.ncap.gz": {"http-file.pcap", "hello.txt"}, payload: nil} {
		data, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		if want == nil && fmt.Sprintf("%x", sha256.Sum256(data)) != "51e75b08a1c9ef9edcd25fc212e86142aec31d2bc5349937f9968f3d2cbefa85" || want != nil && !auditMentions(data, want) {
			t.Fatalf("fixture differs from the verified offline decode: %s", name)
		}
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	qualifyPassiveBrowser(t, dir, "qualify-offline-http.mjs")
}

func qualifyPassiveBrowser(t *testing.T, dir, script string) {
	t.Helper()
	server := NewServer("127.0.0.1:0", dir, nil, "", false, false, false, nil, nil, false)
	runPassiveBrowser(t, server, dir, script)
}

func TestOfflineCaptureSwitchBrowser(t *testing.T) {
	fixture := os.Getenv("NETCAP_SWITCH_BROWSER_FIXTURE")
	if fixture == "" {
		t.Skip("requires the verified synthetic DHCP and ARP fixtures")
	}
	isolateBrowserFixture(t)
	dir := t.TempDir()
	server := completedSwitchFixture(t, fixture, dir)
	runPassiveBrowser(t, server, server.outDir, "qualify-capture-switch.mjs")
}

func completedSwitchFixture(t *testing.T, fixture, dir string) *Server {
	t.Helper()
	pins := map[string][]string{
		"arp.pcap":            {"c5969b19c396e65783d897339ecb86e31a73b23c78fb9ff517c6a329d83e0fb5"},
		"dhcp.pcap":           {"d10c46202adb7fe61b69e0046781050a3efac54e11e44c74dd75d23bc6e9f45c"},
		"arp/ARP.ncap.gz":     {"5b95a040a3ee795de9a9de313fd6653bfc4dca9e70dd6dbbd4b7306291798a95", "69f89eddaae039a577fdc3862f8fbb023acfdb4de1215e597d30274edc48b20c"},
		"dhcp/DHCPv4.ncap.gz": {"5e274a5cfb2ca2699a8af64734626ae1a1158691f00d2260d74e80537852fb83", "7a54a562f49fc9d04943fb4128af143ea9875715db21061ce712e4c5989374a7"},
	}
	loaded := make(map[string]string, len(pins))
	for name, pin := range pins {
		data, err := os.ReadFile(filepath.Join(fixture, name))
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		if err != nil || !slices.Contains(pin, digest) {
			t.Fatalf("unverified switch fixture %s: %v", name, err)
		}
		loaded[name] = digest
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dhcp, arp := filepath.Join(dir, "dhcp.pcap"), filepath.Join(dir, "arp.pcap")
	server := NewServer("127.0.0.1:0", dir, []string{dhcp, arp}, "", false, false, false, nil, nil, false)
	server.SetFileOutputDir(dhcp, filepath.Join(dir, "dhcp"))
	server.SetFileOutputDir(arp, filepath.Join(dir, "arp"))
	server.completedFiles[dhcp], server.completedFiles[arp] = true, true
	server.outDir, server.activeInputFile, server.isProcessing = filepath.Join(dir, "dhcp"), dhcp, false
	t.Cleanup(func() {
		for name, pin := range loaded {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != pin {
				t.Fatalf("completed fixture changed: %s (%v)", name, err)
			}
		}
	})
	return server
}

func runPassiveBrowser(t *testing.T, server *Server, dir, script string) {
	t.Helper()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Stop(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "node", filepath.Join("scripts", script), server.GetURL())
	command.WaitDelay = 2 * time.Second
	command.Dir = "frontend"
	command.Env = append(browserFixtureEnvironment(t, dir), "NETCAP_TEST_LOCAL_TOKEN="+server.LocalAccessToken())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("passive browser: %v\n%s", err, output)
	}
}
