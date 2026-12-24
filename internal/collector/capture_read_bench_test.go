package collector

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

func writeBenchPCAP(b *testing.B, packets int) string {
	b.Helper()
	frame := make([]byte, 64)
	pcap := inputPCAPHeader(binary.LittleEndian, false, 64, layers.LinkTypeEthernet)
	for i := 0; i < packets; i++ {
		pcap = append(pcap, inputPCAPRecord(binary.LittleEndian, uint32(i+1), 0, 64, 64, frame)...)
	}
	path := filepath.Join(b.TempDir(), "bench.pcap")
	if err := os.WriteFile(path, pcap, 0600); err != nil {
		b.Fatal(err)
	}
	return path
}

func BenchmarkCaptureRead(b *testing.B) {
	path := writeBenchPCAP(b, 20000)
	b.SetBytes(int64(24 + 20000*(16+64)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, f, err := openCaptureInput(path, false)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, _, err = r.ZeroCopyReadPacketData()
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				b.Fatal(err)
			}
		}
		f.Close()
	}
}

type delayedReader struct {
	r     io.Reader
	delay time.Duration
}

func (d delayedReader) Read(p []byte) (int, error) {
	time.Sleep(d.delay)
	return d.r.Read(p)
}

func BenchmarkCaptureReadSlowFilesystem(b *testing.B) {
	// Larger than 8 MiB so each candidate buffer size issues a different
	// number of delayed reads. 200000 * (16+64) + 24 = 16,000,024 bytes.
	path := writeBenchPCAP(b, 200000)
	for _, size := range []int{4 << 10, 1 << 20, 4 << 20, 8 << 20} {
		b.Run(itoaBenchSize(size), func(b *testing.B) {
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f, err := os.Open(path)
				if err != nil {
					b.Fatal(err)
				}
				slow := delayedReader{r: f, delay: 50 * time.Microsecond}
				counter := &countingReader{r: slow}
				stream, err := newCaptureStreamSize(counter, size)
				if err != nil {
					f.Close()
					b.Fatal(err)
				}
				reader := &boundedPCAPReader{captureStream: stream}
				var header [24]byte
				if err = reader.read(header[:]); err != nil {
					f.Close()
					b.Fatal(err)
				}
				reader.order = binary.LittleEndian
				reader.minor = 4
				for {
					_, _, err = reader.ZeroCopyReadPacketData()
					if err == io.EOF {
						break
					}
					if err != nil {
						f.Close()
						b.Fatal(err)
					}
				}
				f.Close()
			}
		})
	}
}

func itoaBenchSize(n int) string {
	switch n {
	case 4 << 10:
		return "4KiB"
	case 1 << 20:
		return "1MiB"
	case 4 << 20:
		return "4MiB"
	case 8 << 20:
		return "8MiB"
	default:
		return "buf"
	}
}
