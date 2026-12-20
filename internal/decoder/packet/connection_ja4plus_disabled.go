//go:build !ja4plus

package packet

func calculateJA4L(conn *connection) {
	publishHandshakeTiming(conn)
}
