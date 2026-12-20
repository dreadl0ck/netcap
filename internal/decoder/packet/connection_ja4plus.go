//go:build ja4plus

package packet

import "github.com/dreadl0ck/netcap/internal/ja4plusadapter"

// Timestamps are published for every build; only the JA4L method is opt-in.
func calculateJA4L(conn *connection) {
	publishHandshakeTiming(conn)
	if conn.synTimestamp > 0 && conn.synAckTimestamp > 0 {
		conn.Connection.Ja4LClient = ja4plusadapter.ComputeJA4L(conn.Connection.TcpRttNanos, conn.synTTL)
	}
	if conn.clientHelloTimestamp > 0 && conn.serverHelloTimestamp > 0 {
		conn.Connection.Ja4LServer = ja4plusadapter.ComputeJA4L(conn.Connection.TlsHandshakeNanos, conn.synTTL)
	}
}
