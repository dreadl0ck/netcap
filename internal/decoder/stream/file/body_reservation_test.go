package file

import (
	"bytes"
	"io"
	"testing"
)

// hiddenLen hides bytes.Reader's Len, as multipart and transfer decoders do.
type hiddenLen struct{ r io.Reader }

func (h hiddenLen) Read(p []byte) (int, error) { return h.r.Read(p) }

func startBodyBudget(t *testing.T, inflight int64) {
	t.Helper()
	cfg, old := GetDefaultConfig(), GetGlobalConfig()
	cfg.FileExtraction.SizeLimits.MaxFileSize = 100 << 20
	cfg.FileExtraction.SizeLimits.MaxInflightBytes = inflight
	SetGlobalConfig(cfg)
	t.Cleanup(func() { SetGlobalConfig(old) })
	if err := StartAnalysis(t.TempDir(), "body-reservation"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := FinishAnalysis(); err != nil {
			t.Error(err)
		}
	})
}

func budgetUsed() int64 {
	extractionBudget.Lock()
	defer extractionBudget.Unlock()
	return extractionBudget.used
}

// A body just above a power of two used to keep a doubled reservation
// (8 MiB for 4.2 MB); held bodies now reserve their own size.
func TestReadBodyHeldReservationMatchesBody(t *testing.T) {
	startBodyBudget(t, 100<<20)
	for _, size := range []int{1000, 4<<20 + 100_000, 9_000_000, 35_000_000} {
		want := bytes.Repeat([]byte{0xA5}, size)
		body, release, err := ReadBody(hiddenLen{bytes.NewReader(want)})
		if err != nil || !bytes.Equal(body, want) {
			t.Fatalf("size %d: len=%d err=%v", size, len(body), err)
		}
		if used := budgetUsed(); used > int64(size)+bodyTrimSlack {
			t.Fatalf("size %d: held reservation %d", size, used)
		}
		release()
		if used := budgetUsed(); used != 0 {
			t.Fatalf("size %d: %d bytes not released", size, used)
		}
	}
}

func TestReadBodyLimitHintReservesOnce(t *testing.T) {
	startBodyBudget(t, 16<<20)
	want := bytes.Repeat([]byte("z"), 6_000_000)
	body, release, err := ReadBodyLimitHint(hiddenLen{bytes.NewReader(want)}, 100<<20, int64(len(want)))
	defer release()
	if err != nil || !bytes.Equal(body, want) {
		t.Fatalf("len=%d err=%v", len(body), err)
	}
	if used := budgetUsed(); used != int64(len(want))+1 {
		t.Fatalf("reservation %d, want %d", used, len(want)+1)
	}
	// A wrong (too small) hint still reads the whole body.
	short, releaseShort, err := ReadBodyLimitHint(hiddenLen{bytes.NewReader(want[:1_000_000])}, 100<<20, 10)
	defer releaseShort()
	if err != nil || len(short) != 1_000_000 {
		t.Fatalf("short hint: len=%d err=%v", len(short), err)
	}
}

// Three 4.5 MB bodies held together fit an 18 MiB budget; doubling reserved
// 8 MiB for the first and refused the third.
func TestReadBodyConcurrentHeldBodiesFitBudget(t *testing.T) {
	startBodyBudget(t, 18<<20)
	var releases []func()
	defer func() {
		for _, r := range releases {
			r()
		}
	}()
	for i := range 3 {
		want := bytes.Repeat([]byte{byte(i)}, 4_500_000)
		body, release, err := ReadBody(hiddenLen{bytes.NewReader(want)})
		releases = append(releases, release)
		if err != nil || !bytes.Equal(body, want) {
			t.Fatalf("body %d: len=%d err=%v", i, len(body), err)
		}
	}
}
