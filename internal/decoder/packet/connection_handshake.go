package packet

// publishHandshakeTiming copies observed handshake clocks onto the exported
// Connection fields. JA4L fingerprints stay behind the ja4plus build tag.
func publishHandshakeTiming(conn *connection) {
	co := conn.Connection
	co.SynTimestamp = conn.synTimestamp
	co.SynAckTimestamp = conn.synAckTimestamp
	co.ClientHelloTimestamp = conn.clientHelloTimestamp
	co.ServerHelloTimestamp = conn.serverHelloTimestamp
	co.SynTtl = int32(conn.synTTL)
	co.TcpRttNanos = 0
	co.TlsHandshakeNanos = 0
	if conn.synTimestamp > 0 && conn.synAckTimestamp > 0 {
		co.TcpRttNanos = conn.synAckTimestamp - conn.synTimestamp
	}
	if conn.clientHelloTimestamp > 0 && conn.serverHelloTimestamp > 0 {
		co.TlsHandshakeNanos = conn.serverHelloTimestamp - conn.clientHelloTimestamp
	}
	if tls := co.StreamingTLS; tls != nil {
		tls.HandshakeNanos = co.TlsHandshakeNanos
		tls.JA4Present = co.Ja4 != ""
		if conn.sni != "" {
			tls.SNIPresent = true
		}
	}
}
