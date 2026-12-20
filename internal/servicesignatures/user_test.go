package servicesignatures

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var redis = UserSignature{ID: "lab.redis", Protocol: "redis", Transport: "tcp", Ports: []int{6379}, Pattern: `^-ERR unknown command|^\+PONG`, Product: "Redis"}

func TestUserSignaturesMatchBeforeBuiltinsAndHonourPorts(t *testing.T) {
	ssh := UserSignature{ID: "lab.openssh", Protocol: "ssh", Transport: "tcp", Pattern: `^SSH-2\.0-OpenSSH_(?P<v>[0-9.p]+)`, Product: "OpenSSH", Version: "${v}"}
	e, err := Builtin().WithUser([]UserSignature{redis, ssh})
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := e.IdentifyPort([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"), "tcp", "server-to-client", 22); !ok || r.ID != "lab.openssh" || r.Product != "OpenSSH" || r.Version != "9.6p1" {
		t.Fatalf("user rule did not take precedence: %+v %v", r, ok)
	}
	if r, ok := e.IdentifyPort([]byte("+PONG\r\n"), "tcp", "server-to-client", 6379); !ok || r.ID != "lab.redis" || r.Product != "Redis" {
		t.Fatalf("redis: %+v %v", r, ok)
	}
	for _, tc := range []struct {
		port      int
		transport string
		direction string
	}{{6380, "tcp", "server-to-client"}, {0, "tcp", "server-to-client"}, {6379, "udp", "server-to-client"}, {6379, "tcp", "client-to-server"}} {
		if r, ok := e.IdentifyPort([]byte("+PONG\r\n"), tc.transport, tc.direction, tc.port); ok {
			t.Fatalf("%+v matched %+v", tc, r)
		}
	}
	if r, ok := e.Identify([]byte("HTTP/1.1 200 OK\r\n"), "tcp", "server-to-client"); !ok || r.ID != "netcap.http.response.v1" {
		t.Fatalf("builtins no longer apply: %+v %v", r, ok)
	}
	if got := Builtin().User(); len(got) != 0 {
		t.Fatalf("WithUser mutated the builtin engine: %+v", got)
	}
}

func TestUserSignatureValidation(t *testing.T) {
	for name, mutate := range map[string]func(*UserSignature){
		"reserved id":   func(s *UserSignature) { s.ID = "netcap.redis" },
		"bad id":        func(s *UserSignature) { s.ID = "Redis Server" },
		"bad protocol":  func(s *UserSignature) { s.Protocol = "re dis" },
		"transport":     func(s *UserSignature) { s.Transport = "sctp" },
		"empty pattern": func(s *UserSignature) { s.Pattern = "" },
		"invalid regex": func(s *UserSignature) { s.Pattern = "(" },
		"matches empty": func(s *UserSignature) { s.Pattern = ".*" },
		"long pattern":  func(s *UserSignature) { s.Pattern = "a" + strings.Repeat("b", MaxPatternBytes) },
		"port":          func(s *UserSignature) { s.Ports = []int{0} },
		"repeated port": func(s *UserSignature) { s.Ports = []int{1, 1} },
	} {
		s := redis
		mutate(&s)
		if err := ValidateUser([]UserSignature{s}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := ValidateUser([]UserSignature{redis, redis}); err == nil {
		t.Error("duplicate ids accepted")
	}
}

func TestUserSignaturesPersistAndRejectInvalidFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", UserFileName)
	if got, err := LoadUser(path); err != nil || len(got) != 0 {
		t.Fatalf("missing file: %+v %v", got, err)
	}
	if err := SaveUser(path, []UserSignature{redis}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadUser(path)
	if err != nil || len(got) != 1 || got[0].ID != redis.ID || got[0].Ports[0] != 6379 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	bad := redis
	bad.Pattern = "("
	if err := SaveUser(path, []UserSignature{bad}); err == nil {
		t.Fatal("invalid signature saved")
	}
	if got, _ := LoadUser(path); len(got) != 1 {
		t.Fatal("failed save replaced the file")
	}
	if err := os.WriteFile(path, []byte(`{"format":"other","schema_version":1,"signatures":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUser(path); err == nil {
		t.Fatal("foreign file accepted")
	}
}

func TestUserSignatureCapturesStayPrintableAndBounded(t *testing.T) {
	s := UserSignature{ID: "lab.binary", Protocol: "x", Transport: "tcp", Pattern: `(?s)^\x00\x01(.*)`, Product: "$1"}
	r, ok, err := TestUser(s, append([]byte{0, 1, 'A', 0x7f, '\n'}, []byte(strings.Repeat("b", 400))...))
	if err != nil || !ok || r.Product != "A"+strings.Repeat("b", maxCaptureBytes-1) {
		t.Fatalf("%q %v %v", r.Product, ok, err)
	}
}

func TestInventoryRecordsUserSignatures(t *testing.T) {
	e, err := Builtin().WithUser([]UserSignature{redis})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteInventory(dir, e.Inventory("capture", nil)); err != nil {
		t.Fatal(err)
	}
	i, err := ReadInventory(filepath.Join(dir, InventoryFileName))
	if err != nil || len(i.User) != 1 || i.User[0].ID != redis.ID || !strings.Contains(strings.Join(i.Protocols, ","), "redis") {
		t.Fatalf("%+v %v", i, err)
	}
}
