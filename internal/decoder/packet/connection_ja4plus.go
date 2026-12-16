//go:build ja4plus

package packet

import "github.com/dreadl0ck/netcap/internal/ja4plusadapter"

// Timestamps are tracked in connection_observation.go; only the JA4L method is opt-in.
func calculateJA4L(conn *connection) {
	conn.Connection.SynTimestamp = conn.synTimestamp
	conn.Connection.SynAckTimestamp = conn.synAckTimestamp
	conn.Connection.ClientHelloTimestamp = conn.clientHelloTimestamp
	conn.Connection.ServerHelloTimestamp = conn.serverHelloTimestamp
	conn.Connection.SynTtl = int32(conn.synTTL)

	if conn.synTimestamp > 0 && conn.synAckTimestamp > 0 {
		conn.Connection.TcpRttNanos = conn.synAckTimestamp - conn.synTimestamp
		conn.Connection.Ja4LClient = ja4plusadapter.ComputeJA4L(conn.Connection.TcpRttNanos, conn.synTTL)
	}
	if conn.clientHelloTimestamp > 0 && conn.serverHelloTimestamp > 0 {
		conn.Connection.TlsHandshakeNanos = conn.serverHelloTimestamp - conn.clientHelloTimestamp
		conn.Connection.Ja4LServer = ja4plusadapter.ComputeJA4L(conn.Connection.TlsHandshakeNanos, conn.synTTL)
	}
}
