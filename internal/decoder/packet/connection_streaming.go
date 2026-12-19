package packet

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/dreadl0ck/tlsx"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/types"
)

const (
	maxHTTPHeaderBytes = 64 << 10
	httpModeHeaders    = 0
	httpModeBody       = 1
	httpModeChunkSize  = 2
	httpModeChunkData  = 3
	httpModeTrailers   = 4
)

// httpSide reassembles one TCP direction far enough to count HTTP/1 messages.
type httpSide struct {
	buf       []byte
	next      uint32
	seen      bool
	dead      bool
	mode      byte
	bodyLeft  int64
	chunkLeft int64
}

type httpAssembly struct {
	client httpSide
	server httpSide
}

func streamingTLS(conn *connection) *types.ConnectionStreamingTLS {
	if conn.StreamingTLS == nil {
		conn.StreamingTLS = &types.ConnectionStreamingTLS{}
	}
	return conn.StreamingTLS
}

func streamingHTTP(conn *connection) *types.ConnectionStreamingHTTP {
	if conn.StreamingHTTP == nil {
		conn.StreamingHTTP = &types.ConnectionStreamingHTTP{}
	}
	return conn.StreamingHTTP
}

func noteClientHelloSummary(conn *connection, hello *tlsx.ClientHello) {
	tls := streamingTLS(conn)
	tls.ClientHelloPresent = true
	tls.SNIPresent = hello.SNI != ""
	tls.ALPNPresent = len(hello.ALPNs) > 0
	tls.CipherSuiteCount = uint32(len(hello.CipherSuites))
	tls.ExtensionCount = uint32(len(hello.AllExtensions))
	tls.Version = clientHelloVersion(hello)
	tls.JA4Present = conn.Ja4 != ""
}

func clientHelloVersion(hello *tlsx.ClientHello) uint32 {
	var best uint16
	for _, version := range hello.SupportedVersions {
		if v := uint16(version); v > best && v&0x0f0f != 0x0a0a {
			best = v
		}
	}
	if best != 0 {
		return uint32(best)
	}
	return uint32(hello.HandshakeVersion)
}

func segmentServerHello(payload []byte) *tlsx.ServerHello {
	if len(payload) < 9 || payload[0] != 22 || payload[1] != 3 || payload[5] != 2 {
		return nil
	}
	record := int(payload[3])<<8 | int(payload[4])
	handshake := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	if handshake+4 > record || record > maxTLSRecord || len(payload) < 5+record {
		return nil
	}
	var hello tlsx.ServerHello
	if hello.Unmarshal(payload[:5+record]) != nil {
		return nil
	}
	return &hello
}

func noteServerHello(conn *connection, p gopacket.Packet) {
	tcp, ok := p.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	hello := segmentServerHello(tcp.LayerPayload())
	if hello == nil {
		if payload := tcp.LayerPayload(); len(payload) > 5 && payload[0] == 0x16 && payload[1] == 3 && payload[5] == 2 {
			streamingTLS(conn).ServerHelloPresent = true
		}
		return
	}
	tls := streamingTLS(conn)
	tls.ServerHelloPresent = true
	tls.JA4SPresent = true
	if hello.AlpnProtocol != "" {
		tls.ALPNPresent = true
	}
	if hello.SupportedVersion != 0 {
		tls.Version = uint32(hello.SupportedVersion)
	} else if hello.Vers != 0 {
		tls.Version = uint32(hello.Vers)
	}
}

func trackStreamingHTTP(conn *connection, p gopacket.Packet) {
	tcp, ok := p.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	payload := tcp.LayerPayload()
	if len(payload) == 0 {
		return
	}
	if conn.http == nil {
		conn.http = &httpAssembly{}
	}
	side := &conn.http.server
	if fromClient(conn, p) {
		side = &conn.http.client
	}
	seq := tcp.Seq
	if tcp.SYN {
		seq++
	}
	if !side.ingest(seq, payload) {
		return
	}
	side.parse(conn)
}

func (s *httpSide) ingest(seq uint32, payload []byte) bool {
	if s.dead {
		return false
	}
	if !s.seen {
		if !looksLikeHTTPPrefix(payload) {
			s.dead = true
			return false
		}
		s.seen, s.next = true, seq
	}
	if int32(seq-s.next) > 0 {
		s.buf = nil
		s.mode, s.bodyLeft, s.chunkLeft = httpModeHeaders, 0, 0
		if !looksLikeHTTP(payload) {
			s.dead = true
			return false
		}
		s.next = seq
	} else if int32(seq-s.next) < 0 {
		overlap := s.next - seq
		if overlap >= uint32(len(payload)) {
			return true
		}
		payload = payload[overlap:]
	}
	if len(s.buf)+len(payload) > maxHTTPHeaderBytes && s.mode == httpModeHeaders {
		s.dead = true
		s.buf = nil
		return false
	}
	s.buf = append(s.buf, payload...)
	s.next += uint32(len(payload))
	return true
}

func looksLikeHTTPPrefix(payload []byte) bool {
	if looksLikeHTTP(payload) {
		return true
	}
	for _, prefix := range []string{"GET ", "POST ", "HEAD ", "PUT ", "PATCH ", "DELETE ", "OPTIONS ", "CONNECT ", "HTTP/"} {
		if len(payload) < len(prefix) && strings.HasPrefix(prefix, string(payload)) {
			return true
		}
	}
	return false
}

func looksLikeHTTP(payload []byte) bool {
	return bytes.HasPrefix(payload, []byte("HTTP/")) ||
		bytes.HasPrefix(payload, []byte("GET ")) ||
		bytes.HasPrefix(payload, []byte("POST ")) ||
		bytes.HasPrefix(payload, []byte("HEAD ")) ||
		bytes.HasPrefix(payload, []byte("PUT ")) ||
		bytes.HasPrefix(payload, []byte("PATCH ")) ||
		bytes.HasPrefix(payload, []byte("DELETE ")) ||
		bytes.HasPrefix(payload, []byte("OPTIONS ")) ||
		bytes.HasPrefix(payload, []byte("CONNECT "))
}

func (s *httpSide) parse(conn *connection) {
	for !s.dead && len(s.buf) > 0 {
		switch s.mode {
		case httpModeHeaders:
			if !s.parseHeaders(conn) {
				return
			}
		case httpModeBody:
			if !s.consumeBody() {
				return
			}
		case httpModeChunkSize:
			if !s.parseChunkSize() {
				return
			}
		case httpModeChunkData:
			if !s.consumeChunk() {
				return
			}
		case httpModeTrailers:
			if !s.consumeTrailers() {
				return
			}
		default:
			s.dead = true
			return
		}
	}
}

func (s *httpSide) parseHeaders(conn *connection) bool {
	header, rest, ok := splitHTTPHeader(s.buf)
	if !ok {
		return false
	}
	msg, ok := parseHTTPHeader(header)
	if !ok {
		s.dead = true
		s.buf = nil
		return false
	}
	s.buf = rest
	noteHTTPMessage(conn, msg)
	s.beginBody(msg)
	return true
}

func splitHTTPHeader(buf []byte) (header, rest []byte, ok bool) {
	if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
		return buf[:i+4], buf[i+4:], true
	}
	if i := bytes.Index(buf, []byte("\n\n")); i >= 0 {
		return buf[:i+2], buf[i+2:], true
	}
	return nil, buf, false
}

type httpMessage struct {
	request       bool
	method        string
	status        int
	host          string
	userAgent     string
	contentLength int64
	hasLength     bool
	chunked       bool
	noBody        bool
}

func parseHTTPHeader(header []byte) (httpMessage, bool) {
	lines := splitHTTPLines(header)
	if len(lines) == 0 {
		return httpMessage{}, false
	}
	msg, ok := parseHTTPStartLine(lines[0])
	if !ok {
		return httpMessage{}, false
	}
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		applyHTTPHeader(&msg, strings.TrimSpace(name), strings.TrimSpace(value))
	}
	if msg.request && (msg.method == "HEAD" || msg.method == "CONNECT") {
		msg.noBody = msg.method == "HEAD"
	}
	if !msg.request && (msg.status/100 == 1 || msg.status == 204 || msg.status == 304) {
		msg.noBody = true
	}
	return msg, true
}

func splitHTTPLines(header []byte) []string {
	text := strings.ReplaceAll(string(header), "\r\n", "\n")
	raw := strings.Split(text, "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func parseHTTPStartLine(line string) (httpMessage, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return httpMessage{}, false
	}
	if strings.HasPrefix(parts[0], "HTTP/") {
		status, err := strconv.Atoi(parts[1])
		if err != nil || status < 100 || status > 999 {
			return httpMessage{}, false
		}
		return httpMessage{status: status}, true
	}
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return httpMessage{}, false
	}
	return httpMessage{request: true, method: strings.ToUpper(parts[0])}, true
}

func applyHTTPHeader(msg *httpMessage, name, value string) {
	switch strings.ToLower(name) {
	case "host":
		msg.host = value
	case "user-agent":
		msg.userAgent = value
	case "content-length":
		if n, err := strconv.ParseInt(value, 10, 64); err == nil && n >= 0 {
			msg.contentLength, msg.hasLength = n, true
		}
	case "transfer-encoding":
		if strings.Contains(strings.ToLower(value), "chunked") {
			msg.chunked = true
		}
	}
}

func noteHTTPMessage(conn *connection, msg httpMessage) {
	http := streamingHTTP(conn)
	if msg.request {
		http.RequestCount++
		switch msg.method {
		case "POST", "PUT", "PATCH", "DELETE":
			http.WriteMethodCount++
			http.POSTOrWrite = true
		}
		if msg.host != "" {
			http.HostPresent = true
			http.HostLenSum += uint64(len(msg.host))
			if n := uint32(len(msg.host)); n > http.HostLenMax {
				http.HostLenMax = n
			}
		}
		if msg.userAgent != "" {
			http.UserAgentPresent = true
			http.UserAgentLenSum += uint64(len(msg.userAgent))
			if n := uint32(len(msg.userAgent)); n > http.UserAgentLenMax {
				http.UserAgentLenMax = n
			}
		}
		return
	}
	http.ResponseCount++
	switch msg.status / 100 {
	case 2:
		http.Status2XX++
	case 3:
		http.Status3XX++
	case 4:
		http.Status4XX++
	case 5:
		http.Status5XX++
	}
}

func (s *httpSide) beginBody(msg httpMessage) {
	switch {
	case msg.noBody:
		s.mode = httpModeHeaders
	case msg.chunked:
		s.mode = httpModeChunkSize
	case msg.hasLength:
		s.mode, s.bodyLeft = httpModeBody, msg.contentLength
		if s.bodyLeft == 0 {
			s.mode = httpModeHeaders
		}
	case msg.request:
		s.mode = httpModeHeaders
	default:
		s.mode, s.bodyLeft = httpModeBody, -1
	}
}

func (s *httpSide) consumeBody() bool {
	if s.bodyLeft < 0 {
		s.buf = nil
		return false
	}
	if int64(len(s.buf)) < s.bodyLeft {
		s.bodyLeft -= int64(len(s.buf))
		s.buf = s.buf[:0]
		return false
	}
	s.buf = s.buf[s.bodyLeft:]
	s.bodyLeft = 0
	s.mode = httpModeHeaders
	return true
}

func (s *httpSide) parseChunkSize() bool {
	line, rest, ok := splitHTTPLine(s.buf)
	if !ok {
		return false
	}
	sizeText, _, _ := strings.Cut(line, ";")
	n, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
	if err != nil || n < 0 {
		s.dead = true
		s.buf = nil
		return false
	}
	s.buf = rest
	if n == 0 {
		s.mode = httpModeTrailers
		return true
	}
	s.mode, s.chunkLeft = httpModeChunkData, n+2
	return true
}

func (s *httpSide) consumeChunk() bool {
	if int64(len(s.buf)) < s.chunkLeft {
		s.chunkLeft -= int64(len(s.buf))
		s.buf = s.buf[:0]
		return false
	}
	s.buf = s.buf[s.chunkLeft:]
	s.chunkLeft = 0
	s.mode = httpModeChunkSize
	return true
}

func (s *httpSide) consumeTrailers() bool {
	if len(s.buf) >= 2 && (bytes.HasPrefix(s.buf, []byte("\r\n")) || s.buf[0] == '\n') {
		if s.buf[0] == '\n' {
			s.buf = s.buf[1:]
		} else {
			s.buf = s.buf[2:]
		}
		s.mode = httpModeHeaders
		return true
	}
	_, rest, ok := splitHTTPHeader(append([]byte("\r\n"), s.buf...))
	if !ok {
		_, rest, ok = splitHTTPLine(s.buf)
		if !ok {
			return false
		}
		s.buf = rest
		return true
	}
	s.buf = rest
	s.mode = httpModeHeaders
	return true
}

func splitHTTPLine(buf []byte) (line string, rest []byte, ok bool) {
	if i := bytes.IndexByte(buf, '\n'); i >= 0 {
		return strings.TrimRight(string(buf[:i]), "\r"), buf[i+1:], true
	}
	return "", buf, false
}

func marshalHTTPAssembly(a *httpAssembly) []byte {
	if a == nil {
		return nil
	}
	var buf bytes.Buffer
	writeHTTPSide(&buf, &a.client)
	writeHTTPSide(&buf, &a.server)
	return buf.Bytes()
}

func writeHTTPSide(buf *bytes.Buffer, s *httpSide) {
	var flags byte
	if s.seen {
		flags |= 1
	}
	if s.dead {
		flags |= 2
	}
	buf.WriteByte(flags)
	buf.WriteByte(s.mode)
	_ = binary.Write(buf, binary.LittleEndian, s.next)
	_ = binary.Write(buf, binary.LittleEndian, s.bodyLeft)
	_ = binary.Write(buf, binary.LittleEndian, s.chunkLeft)
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(s.buf)))
	buf.Write(s.buf)
}

func unmarshalHTTPAssembly(b []byte) (*httpAssembly, error) {
	if len(b) == 0 {
		return nil, nil
	}
	a := &httpAssembly{}
	rest, err := readHTTPSide(b, &a.client)
	if err != nil {
		return nil, err
	}
	if _, err = readHTTPSide(rest, &a.server); err != nil {
		return nil, err
	}
	return a, nil
}

func readHTTPSide(b []byte, s *httpSide) ([]byte, error) {
	if len(b) < 26 {
		return nil, errHelloState
	}
	s.seen, s.dead = b[0]&1 != 0, b[0]&2 != 0
	s.mode = b[1]
	s.next = binary.LittleEndian.Uint32(b[2:])
	s.bodyLeft = int64(binary.LittleEndian.Uint64(b[6:]))
	s.chunkLeft = int64(binary.LittleEndian.Uint64(b[14:]))
	n := binary.LittleEndian.Uint32(b[22:])
	b = b[26:]
	if uint32(len(b)) < n || n > maxHTTPHeaderBytes {
		return nil, errHelloState
	}
	s.buf = append([]byte(nil), b[:n]...)
	return b[n:], nil
}
