//go:build !ja4plus

package packet

import (
	"github.com/gopacket/gopacket"
)

func trackJA4LTiming(conn *connection, packet gopacket.Packet) {
	trackClientHello(conn, packet)
}

func calculateJA4L(*connection) {}
