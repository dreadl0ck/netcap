package rules

import (
	"slices"
	"strconv"
	"testing"

	"github.com/dreadl0ck/netcap/types"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"
)

// portFacts records how an expression uses port numbers and whether it knows
// which side of the connection opened it.
type portFacts struct {
	highPort bool // a positive comparison with a port of 1024 or more
	negated  bool // "not this port" or "not one of these ports"
	notACK   bool // !ACK
}

func isPortIdentifier(node ast.Node) bool {
	id, ok := node.(*ast.IdentifierNode)
	return ok && (id.Value == "DstPort" || id.Value == "SrcPort")
}

func isPortOperand(node ast.Node) bool {
	if isPortIdentifier(node) {
		return true
	}
	call, ok := node.(*ast.CallNode)
	if !ok || len(call.Arguments) != 1 {
		return false
	}
	callee, ok := call.Callee.(*ast.IdentifierNode)
	return ok && callee.Value == "ParsePort" && isPortIdentifier(call.Arguments[0])
}

func literalPorts(node ast.Node) []int {
	switch n := node.(type) {
	case *ast.IntegerNode:
		return []int{n.Value}
	case *ast.StringNode:
		if port, err := strconv.Atoi(n.Value); err == nil {
			return []int{port}
		}
	case *ast.ArrayNode:
		var ports []int
		for _, element := range n.Nodes {
			ports = append(ports, literalPorts(element)...)
		}
		return ports
	}
	return nil
}

func scanPortFacts(node ast.Node, negated bool, facts *portFacts) {
	switch n := node.(type) {
	case *ast.UnaryNode:
		flip := n.Operator == "!" || n.Operator == "not"
		if id, ok := n.Node.(*ast.IdentifierNode); ok && flip && id.Value == "ACK" {
			facts.notACK = true
		}
		scanPortFacts(n.Node, negated != flip, facts)
	case *ast.BinaryNode:
		switch n.Operator {
		case "&&", "||", "and", "or":
			scanPortFacts(n.Left, negated, facts)
			scanPortFacts(n.Right, negated, facts)
		case "==", "!=", "<", "<=", ">", ">=", "in", "not in":
			operand, other := n.Left, n.Right
			if !isPortOperand(operand) {
				operand, other = n.Right, n.Left
			}
			if !isPortOperand(operand) {
				return
			}
			if negated != (n.Operator == "!=" || n.Operator == "not in") {
				facts.negated = true
			} else if slices.ContainsFunc(literalPorts(other), func(port int) bool { return port >= 1024 }) {
				facts.highPort = true
			}
		}
	}
}

type identifierVisitor struct{ seen map[string]bool }

func (v identifierVisitor) Visit(node *ast.Node) {
	if id, ok := (*node).(*ast.IdentifierNode); ok {
		v.seen[id.Value] = true
	}
}

// Rules that key on a port number alone match every packet or flow carrying
// it, including a server's reply to a client whose ephemeral port is that
// number: v0.16.17 raised RTMP, MMS and "Port 1337 Detected" on POP3 and SMTP
// SYN-ACKs, and "TLS on Unusual Port" on a mid-stream capture's server side.
// Ports of 1024 and above, and "not this port" lists, are what real clients
// collide with, so a TCP rule using them must see the initiating SYN, and a
// Connection rule must know which side initiated. Rules under 1024 are skipped:
// clients do not allocate those as ephemeral ports.
func TestPortRulesEstablishWhoInitiated(t *testing.T) {
	config, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}

	exceptions := map[string]string{
		"ICS MQTT Message Storm":     "counts PSH segments toward the broker; a reply flood to one client port is not plausible, and the volume threshold is the gate",
		"ICS Protocol Flooding":      "a 1,000-packet threshold per DstIP is the gate",
		"MySQL External Connection":  "IsPrivateIP(SrcIP) && IsPublicIP(DstIP) already fixes the direction",
		"WinRM PowerShell Execution": "needs the PSH flag, which only TCP records carry; WinRM Connection covers the established flow",
	}

	checked := 0
	seen := map[string]bool{}
	for _, rule := range config.Rules {
		if !rule.Enabled || (rule.Type != "TCP" && rule.Type != "Connection") {
			continue
		}
		tree, err := parser.Parse(rule.Expression)
		if err != nil {
			t.Fatalf("%s: %v", rule.Name, err)
		}
		facts := &portFacts{}
		scanPortFacts(tree.Node, false, facts)
		if !facts.highPort && !facts.negated {
			continue
		}
		checked++

		identifiers := map[string]bool{}
		ast.Walk(&tree.Node, identifierVisitor{identifiers})
		gated := identifiers["TCPInitiatorObserved"]
		if rule.Type == "TCP" {
			gated = identifiers["SYN"] && facts.notACK
		}
		if gated {
			continue
		}
		if _, ok := exceptions[rule.Name]; ok {
			seen[rule.Name] = true
			continue
		}
		t.Errorf("%s (%s) matches a port without establishing who initiated the connection; "+
			"gate it (TCP: SYN && !ACK or ACK && PayloadSize > 0 with dedupe_by [SrcIP, DstIP, DstPort] in a connection_port_gates file; "+
			"Connection: TCPInitiatorObserved) or list it in exceptions with the reason", rule.Name, rule.Type)
	}

	for name := range exceptions {
		if !seen[name] {
			t.Errorf("exception for %q is stale: the rule is gated, disabled or gone", name)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d port rules inspected; the scan no longer sees the embedded pack", checked)
	}
}

// The expression scan has to see through the load-time rewrite and the helper
// wrappers the embedded pack uses.
func TestPortFactsRecognisesTheEmbeddedPackForms(t *testing.T) {
	tests := []struct {
		name, expression         string
		highPort, negated, gated bool
	}{
		{"plain TCP port", `DstPort == 1935`, true, false, false},
		{"low port", `DstPort == 23`, false, false, false},
		{"SYN gate", `DstPort == 1935 && SYN && !ACK`, true, false, false},
		{"connection port", `ParsePort(DstPort) == 1337`, true, false, false},
		{"string port", `DstPort == "5061"`, true, false, false},
		{"port list", `DstPort in ["3306", "1433"]`, true, false, false},
		{"negative comparison", `"TLS" in Applications && DstPort != "443"`, false, true, false},
		{"negated list", `!(ParsePort(DstPort) in [443, 8443])`, false, true, false},
		{"double negation is positive", `!(DstPort != 1935)`, true, false, false},
		{"initiated", `TCPInitiatorObserved && DstPort == "5061"`, true, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := parser.Parse(tt.expression)
			if err != nil {
				t.Fatal(err)
			}
			facts := &portFacts{}
			scanPortFacts(tree.Node, false, facts)
			identifiers := map[string]bool{}
			ast.Walk(&tree.Node, identifierVisitor{identifiers})
			if facts.highPort != tt.highPort || facts.negated != tt.negated || identifiers["TCPInitiatorObserved"] != tt.gated {
				t.Errorf("got highPort=%v negated=%v initiator=%v, want %v %v %v",
					facts.highPort, facts.negated, identifiers["TCPInitiatorObserved"], tt.highPort, tt.negated, tt.gated)
			}
		})
	}
}

// An established flow opened by the client: the shape a real RTMP, MMS or
// 1337 session has once the connection record is complete.
func initiatedFlow(dstPort string, applications ...string) *types.Connection {
	return &types.Connection{
		TransportProto: "TCP", SrcIP: "10.0.0.5", SrcPort: "40000", DstIP: "93.184.216.34", DstPort: dstPort,
		TimestampFirst: 1, CounterSemantics: "tuple-cumulative", TCPInitiatorObserved: true, Established: true,
		PacketsClientToServer: 4, PacketsServerToClient: 4, AppPayloadSize: 64, Applications: applications,
	}
}

// A record built from a server's reply: the capture began mid-flow, or the
// first packet seen was the server's, so the client port sits in DstPort.
func replyFirstFlow(dstPort string, applications ...string) *types.Connection {
	return &types.Connection{
		TransportProto: "TCP", SrcIP: "212.227.17.187", SrcPort: "110", DstIP: "192.168.0.53", DstPort: dstPort,
		TimestampFirst: 1, CounterSemantics: "tuple-cumulative", TCPInitiatorObserved: false, Established: true,
		PacketsClientToServer: 4, PacketsServerToClient: 4, AppPayloadSize: 64, Applications: applications,
	}
}

// v0.16.17 raised RTMP, MMS and "Port 1337 Detected" on a POP3 or SMTP server's
// reply to a client whose ephemeral port was 1935, 1755 or 1337.
func TestStreamingAndLeetPortRulesIgnoreRepliesToEphemeralPorts(t *testing.T) {
	streaming := exampleRules(t, "streaming_protocols.yml")
	suspicious := exampleRules(t, "suspicious_traffic.yml")

	for _, c := range []struct {
		rules map[string]*Rule
		name  string
		port  string
	}{
		{streaming, "RTMP Traffic Detected", "1935"},
		{streaming, "RTMP External Connection", "1935"},
		{streaming, "MMS Protocol Detected", "1755"},
		{streaming, "RTSP Traffic Detected", "554"},
		{streaming, "Icecast Streaming Server Detected", "8000"},
		{suspicious, "Port 1337 Detected", "1337"},
		{suspicious, "WinRM Connection", "5985"},
	} {
		rule := c.rules[c.name]
		if rule == nil || rule.Type != "Connection" {
			t.Fatalf("%s should be a connection rule, got %+v", c.name, rule)
		}
		if !matches(t, rule, initiatedFlow(c.port)) {
			t.Errorf("%s missed a client-initiated session on %s", c.name, c.port)
		}
		reply := replyFirstFlow(c.port)
		if c.name == "RTMP External Connection" {
			reply.DstIP = "93.184.216.34"
		}
		if matches(t, rule, reply) {
			t.Errorf("%s fired on a server reply to client port %s", c.name, c.port)
		}
		// The probe that never got an answer is not a session either.
		probe := initiatedFlow(c.port)
		probe.Established, probe.PacketsServerToClient, probe.AppPayloadSize = false, 0, 0
		if matches(t, rule, probe) {
			t.Errorf("%s fired on an unanswered SYN to %s", c.name, c.port)
		}
	}
}

func TestUnusualPortRulesNeedAnInitiatedFlow(t *testing.T) {
	rules := exampleRules(t, "suspicious_traffic.yml")

	for _, c := range []struct {
		rule   string
		record *types.Connection
		want   bool
	}{
		{"TLS on Unusual Port", initiatedFlow("8444", "TLS"), true},
		{"TLS on Unusual Port", initiatedFlow("443", "TLS"), false},
		// STARTTLS and other explicit-TLS ports that a benign capture is full of.
		{"TLS on Unusual Port", initiatedFlow("587", "TLS"), false},
		{"TLS on Unusual Port", initiatedFlow("143", "TLS"), false},
		{"TLS on Unusual Port", initiatedFlow("6514", "TLS"), false},
		// The capture started mid-flow: 108.160.169.187:443 -> 192.168.0.54:50822.
		{"TLS on Unusual Port", &types.Connection{TransportProto: "TCP", SrcIP: "108.160.169.187", SrcPort: "443", DstIP: "192.168.0.54", DstPort: "50822",
			CounterSemantics: "tuple-cumulative", Applications: []string{"TLS"}}, false},
		// Tor has its own findings; unusual ports should not add another.
		{"TLS on Unusual Port", initiatedFlow("9001", "TLS", "TOR"), false},
		{"TLS on Unusual Port", withTorCertificate(initiatedFlow("8843", "TLS")), false},
		// DTLS runs over UDP, which has no initiator to observe.
		{"TLS on Unusual Port", &types.Connection{TransportProto: "UDP", SrcIP: "10.0.0.5", SrcPort: "40000", DstIP: "93.184.216.34", DstPort: "5684",
			Applications: []string{"DTLS"}}, true},
		// Records written before TCPInitiatorObserved existed carry no counter semantics.
		{"TLS on Unusual Port", &types.Connection{TransportProto: "TCP", SrcIP: "10.0.0.5", SrcPort: "40000", DstIP: "93.184.216.34", DstPort: "8444",
			Applications: []string{"TLS"}}, true},

		{"HTTP on Unusual Port", initiatedFlow("8123", "HTTP"), true},
		{"HTTP on Unusual Port", initiatedFlow("631", "HTTP"), false}, // CUPS/IPP
		{"HTTP on Unusual Port", initiatedFlow("8080", "HTTP"), false},
		{"HTTP on Unusual Port", replyFirstFlow("56774", "HTTP"), false},

		{"SSH on Unusual Port", initiatedFlow("2222", "SSH"), true},
		{"SSH on Unusual Port", initiatedFlow("22", "SSH"), false},
		{"SSH on Unusual Port", replyFirstFlow("51234", "SSH"), false},
	} {
		if got := matches(t, rules[c.rule], c.record); got != c.want {
			t.Errorf("%s on %s:%s %v = %v, want %v", c.rule, c.record.DstIP, c.record.DstPort, c.record.Applications, got, c.want)
		}
	}
}

func withTorCertificate(c *types.Connection) *types.Connection {
	c.TorLikeCertificateSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	return c
}

// Tor relays listen on any port, including 1025 and 5061; the flow is a Tor
// finding, not a Dynamic RPC or SIP-over-TLS one.
func TestPortServiceRulesLeaveTorRelaysToTheTorRules(t *testing.T) {
	sips := exampleRules(t, "important_ports.yml")["SIPS Detected"]
	rpc := exampleRules(t, "industrial_ports.yml")["ICS Dynamic RPC Detected"]

	for _, c := range []struct {
		rule *Rule
		port string
	}{{sips, "5061"}, {rpc, "1025"}} {
		if !matches(t, c.rule, initiatedFlow(c.port, "TLS")) {
			t.Errorf("%s missed an ordinary session on %s", c.rule.Name, c.port)
		}
		if matches(t, c.rule, initiatedFlow(c.port, "TLS", "TOR")) {
			t.Errorf("%s fired on a DPI-identified Tor flow", c.rule.Name)
		}
		if matches(t, c.rule, withTorCertificate(initiatedFlow(c.port, "TLS"))) {
			t.Errorf("%s fired on a flow with a Tor-like certificate", c.rule.Name)
		}
		if matches(t, c.rule, replyFirstFlow(c.port)) {
			t.Errorf("%s fired on a server reply to client port %s", c.rule.Name, c.port)
		}
	}
}

// CTU-13 addresses its LAN with public space: 147.32.84.165 talking SMB to
// 147.32.84.171 raised six critical "External Connection" alerts.
func TestSMBExternalConnectionTreatsTheSame24AsLocal(t *testing.T) {
	rule := exampleRules(t, "important_ports.yml")["SMB External Connection"]
	if rule.Severity != "high" {
		t.Errorf("severity = %s, want high", rule.Severity)
	}

	smb := func(src, dst, port string) *types.Connection {
		c := initiatedFlow(port)
		c.SrcIP, c.DstIP = src, dst

		return c
	}
	for _, c := range []struct {
		name   string
		record *types.Connection
		want   bool
	}{
		{"neris LAN peer on 139", smb("147.32.84.165", "147.32.84.171", "139"), false},
		{"same /24 on 445", smb("147.32.84.165", "147.32.84.1", "445"), false},
		{"next /24", smb("147.32.84.165", "147.32.85.10", "445"), true},
		{"private client, public server", smb("10.0.0.5", "93.184.216.34", "445"), true},
		{"public client, public server in another network", smb("147.32.84.165", "93.184.216.34", "139"), true},
		{"private peer is not external", smb("10.0.0.5", "10.0.0.6", "445"), false},
		// The /24 rule only reads IPv4 addresses; an IPv6 client is judged on the destination alone.
		{"IPv6 client, public IPv6 server", smb("2001:4860:4860::8888", "2a00:1450:4001:81b::200e", "445"), true},
		{"reply-first record", replyFirstFlow("445"), false},
	} {
		if got := matches(t, rule, c.record); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTelnetDetectedIsInventory(t *testing.T) {
	var telnet *Rule
	config, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range config.Rules {
		if rule.Name == "Telnet Detected" {
			telnet = rule
		}
	}
	if telnet == nil || telnet.EffectiveKind() != KindInventory {
		t.Fatalf("Telnet Detected should be inventory; the findings are Telnet External Connection and Telnet Cleartext Login: %+v", telnet)
	}
}

// An AXFR request and its response both carry the question; only the request
// is an attempt.
func TestZoneTransferRuleFiresOnTheRequestOnly(t *testing.T) {
	rule := exampleRules(t, "network_recon.yml")["DNS Zone Transfer Attempt"]
	question := []*types.DNSQuestion{{Name: "example.org", Type: 252}}

	if !matches(t, rule, &types.DNS{QR: false, Questions: question}) {
		t.Error("an AXFR request was missed")
	}
	if matches(t, rule, &types.DNS{QR: true, Questions: question}) {
		t.Error("the AXFR response raised a second alert")
	}
	if matches(t, rule, &types.DNS{QR: false, Questions: []*types.DNSQuestion{{Name: "example.org", Type: 1}}}) {
		t.Error("an A query was reported as a zone transfer")
	}
}
