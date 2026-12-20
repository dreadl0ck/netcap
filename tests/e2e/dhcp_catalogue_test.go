//go:build e2e

package e2e

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/devicecatalog"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestDHCPOption55CLI(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	binary := os.Getenv("NETCAP_TEST_BINARY")
	if binary == "" {
		binary = filepath.Join(temp, "net")
		cmd := exec.Command("go", "build", "-tags=nodpi,noyara,nomagika", "-o", binary, "./cmd/net")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOWORK=off")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build CLI: %v\n%s", err, output)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "internal/devicecatalog/data/dhcp-catalogue-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalogue devicecatalog.DHCP
	if err := json.Unmarshal(data, &catalogue); err != nil {
		t.Fatal(err)
	}
	for _, entry := range catalogue.Entries {
		if entry.Key == "1,3,6" {
			catalogue.Entries = []devicecatalog.DHCPEntry{entry}
			break
		}
	}
	if len(catalogue.Entries) != 1 || len(catalogue.Entries[0].Candidates) != 1 {
		t.Fatal("missing unambiguous reviewed fixture")
	}
	label := catalogue.Entries[0].Candidates[0].Label
	data, err = json.Marshal(catalogue)
	if err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(temp, "reviewed-minimal-dhcp.json")
	if err := os.WriteFile(override, data, 0600); err != nil {
		t.Fatal(err)
	}
	pcap := filepath.Join(temp, "option55.pcap")
	file, err := os.Create(pcap)
	if err != nil {
		t.Fatal(err)
	}
	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	// Only the requesting host may carry the label: not the server, the broadcast
	// address, an unconfigured client's 0.0.0.0 or a relay agent.
	request := func(src, dst net.IP, relay net.IP, ts int64) {
		t.Helper()
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 17, 34, 51, 68, 85}, DstMAC: net.HardwareAddr{255, 255, 255, 255, 255, 255}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolUDP}
		udp := &layers.UDP{SrcPort: 68, DstPort: 67}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		dhcp := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: uint32(ts), ClientHWAddr: eth.SrcMAC, RelayAgentIP: relay, Options: layers.DHCPOptions{layers.NewDHCPOption(53, []byte{1}), layers.NewDHCPOption(55, []byte{1, 3, 6})}}
		buffer := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, dhcp); err != nil {
			t.Fatal(err)
		}
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000+ts, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}, buffer.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	server, relay := net.IPv4(192, 0, 2, 250), net.IPv4(192, 0, 2, 30)
	request(net.IPv4(192, 0, 2, 1), net.IPv4bcast, nil, 0)
	request(net.IPv4zero, net.IPv4bcast, nil, 1)
	request(net.IPv4(192, 0, 2, 20), server, nil, 2)
	request(relay, server, relay, 3)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	labelled := []string{"192.0.2.1", "192.0.2.20"}
	for _, run := range []struct {
		admitted bool
		budget   string
	}{{false, "33554432"}, {true, "33554432"}, {true, "0"}, {true, "1"}} {
		admitted := run.admitted
		config := filepath.Join(temp, "config")
		if err := os.MkdirAll(filepath.Join(config, "dbs"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(config, "dbs/dhcp-fingerprints.json"), []byte(`{"1,3,6":{"device_name":"stale legacy claim"}}`), 0600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(temp, map[bool]string{false: "missing", true: "admitted"}[admitted]+"-"+run.budget)
		cmd := exec.Command(binary, "capture", "-http", "", "-read", pcap, "-out", out, "-include", "Host,DHCPv4", "-dpi=false", "-max-aggregate-state-bytes", run.budget, "-geoDB=false", "-serviceDB=false", "-macDB=false", "-ja4DB=false", "-quiet")
		for _, value := range os.Environ() {
			if !strings.HasPrefix(value, "NC_") {
				cmd.Env = append(cmd.Env, value)
			}
		}
		cmd.Env = append(cmd.Env, "NC_CONFIG_ROOT="+config, "NC_ENRICHMENT_ROOT="+filepath.Join(temp, "absent-channel"))
		if admitted {
			cmd.Env = append(cmd.Env, "NC_DHCP_CATALOGUE="+override)
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("capture admitted=%v: %v\n%s", admitted, err, output)
		}
		reader, err := netio.Open(filepath.Join(out, "Host.ncap.gz"), defaults.BufferSize)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		var found []string
		for {
			var host types.Host
			if err := reader.Next(&host); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(host.Devices, "stale legacy claim") {
				t.Fatal("legacy catalogue activated")
			}
			if slices.Contains(host.Devices, label) {
				found = append(found, host.Addr)
			}
		}
		reader.Close()
		slices.Sort(found)
		if want := map[bool][]string{true: labelled}[admitted]; !slices.Equal(found, want) {
			t.Fatalf("option-55 label admitted=%v budget=%s on %v, want %v", admitted, run.budget, found, want)
		}
	}
}
