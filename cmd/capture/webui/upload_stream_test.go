package webui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type uploadReadCounter struct{ reads int }

func (r *uploadReadCounter) Read([]byte) (int, error) {
	r.reads++
	return 0, io.EOF
}

func TestServiceUploadAdmissionThroughQueueHandoff(t *testing.T) {
	t.Run("drain", func(t *testing.T) { testServiceUploadHandoff(t, false) })
	t.Run("cancel", func(t *testing.T) { testServiceUploadHandoff(t, true) })
}

type heldUploadBody struct {
	started chan struct{}
	release <-chan struct{}
}

func (b heldUploadBody) Read([]byte) (int, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-b.release
	return 0, io.EOF
}

func TestLocalUploadsShareAdmissionWithServiceRoute(t *testing.T) {
	s := &Server{sessionManager: NewSessionManager(10, 60, 10), serviceConfig: &ServiceConfig{}}
	request := func(body io.Reader) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/upload", body)
		r.Header.Set("Content-Type", "multipart/form-data; boundary=fixture")
		return r
	}
	release := make(chan struct{})
	unblock := func() { close(release) }
	defer func() { unblock() }()
	done := make(chan int, 2)
	for range 2 {
		body := heldUploadBody{make(chan struct{}, 1), release}
		go func() {
			w := httptest.NewRecorder()
			s.handleUpload(w, request(body))
			done <- w.Code
		}()
		select {
		case <-body.started:
		case <-time.After(5 * time.Second):
			t.Fatal("local upload did not start reading")
		}
	}
	for _, handle := range []http.HandlerFunc{s.handleUpload, s.handleUploadServiceMode} {
		body, w := &uploadReadCounter{}, httptest.NewRecorder()
		handle(w, request(body))
		if w.Code != http.StatusServiceUnavailable || body.reads != 0 {
			t.Fatalf("saturated upload: status=%d reads=%d", w.Code, body.reads)
		}
	}
	unblock()
	unblock = func() {}
	for range 2 {
		select {
		case code := <-done:
			if code != http.StatusBadRequest {
				t.Fatalf("invalid upload returned %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("upload did not release its slot")
		}
	}
	body, w := &uploadReadCounter{}, httptest.NewRecorder()
	s.handleUpload(w, request(body))
	if w.Code != http.StatusBadRequest || body.reads == 0 {
		t.Fatalf("retry did not reach validation: status=%d reads=%d", w.Code, body.reads)
	}
}

func testServiceUploadHandoff(t *testing.T, cancelWaiting bool) {
	t.Helper()
	s := &Server{
		isServiceMode:  true,
		serviceConfig:  &ServiceConfig{DataDir: t.TempDir(), MaxFileSize: 1024},
		sessionManager: NewSessionManager(10, 60, 10),
		jobQueue:       make(chan *AnalysisJob, 1), shutdownChan: make(chan struct{}),
	}
	s.captureQueueSlots = make(chan struct{}, cap(s.jobQueue))
	s.captureQueueSlots <- struct{}{}
	s.jobQueue <- &AnalysisJob{processingDone: func() { <-s.captureQueueSlots }}
	defer s.stopProcessingAdmission()
	const boundary = "capture-fixture"
	request := func(body io.Reader) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/upload", body)
		r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		return r
	}
	var wire bytes.Buffer
	mw := multipart.NewWriter(&wire)
	if err := mw.SetBoundary(boundary); err != nil {
		t.Fatal(err)
	}
	part, err := mw.CreateFormFile("file", "fixture.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{0xd4, 0xc3, 0xb2, 0xa1}); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	results := make(chan int, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for i := range 2 {
		go func() {
			w := httptest.NewRecorder()
			r := request(bytes.NewReader(wire.Bytes()))
			if i == 0 {
				r = r.WithContext(ctx)
			}
			s.handleUploadServiceMode(w, r)
			results <- w.Code
		}()
	}
	processingAwait(t, func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.processingWork == 2
	})
	if atomic.LoadInt64(&s.jobsScheduled) != 0 || len(s.jobQueue) != 1 {
		t.Fatal("uploads reached scheduling before a queue slot was released")
	}
	check := func(want int, read bool) {
		t.Helper()
		body := &uploadReadCounter{}
		w := httptest.NewRecorder()
		s.handleUploadServiceMode(w, request(body))
		if w.Code != want || (body.reads > 0) != read {
			t.Fatalf("status=%d reads=%d body=%q; want status=%d read=%v", w.Code, body.reads, w.Body, want, read)
		}
	}
	check(http.StatusServiceUnavailable, false)
	remaining := 2
	if cancelWaiting {
		cancel()
		select {
		case code := <-results:
			if code != http.StatusRequestTimeout || atomic.LoadInt64(&s.jobsScheduled) != 0 || len(s.jobQueue) != 1 {
				t.Fatalf("canceled upload: status=%d scheduled=%d queued=%d", code, atomic.LoadInt64(&s.jobsScheduled), len(s.jobQueue))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancel did not release blocked admission")
		}
		check(http.StatusBadRequest, true)
		remaining--
	}
	(<-s.jobQueue).processingDone() // Release the prefilled queue slot.
	for range remaining {
		select {
		case job := <-s.jobQueue:
			job.processingDone()
		case <-time.After(5 * time.Second):
			t.Fatal("upload did not hand off after queue release")
		}
		select {
		case code := <-results:
			if code != http.StatusOK {
				t.Fatalf("admitted upload returned %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("admitted upload did not return")
		}
	}
	if len(s.captureQueueSlots) != 0 || s.IsProcessing() {
		t.Fatal("drained uploads retained queue slots or processing ownership")
	}
	check(http.StatusBadRequest, true)
	s.stopProcessingAdmission()
	check(http.StatusServiceUnavailable, false)
}

func TestCaptureUploadCopyStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	data := bytes.Repeat([]byte("capture"), 64<<10)
	src := &cancelingAuditInput{Reader: bytes.NewReader(data), cancel: cancel}
	var dst bytes.Buffer
	n, err := copyCaptureUpload(ctx, &dst, src)
	if !errors.Is(err, context.Canceled) || n <= 0 || n >= int64(len(data)) || n != int64(src.read) || !bytes.Equal(dst.Bytes(), data[:n]) {
		t.Fatalf("canceled copy: read=%d written=%d err=%v", src.read, n, err)
	}
}

func TestBoundedCaptureUpload(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	for _, tc := range []struct {
		name                        string
		filename                    string
		size                        int
		duplicate, truncate, cancel bool
		ok                          bool
	}{
		{name: "exact limit chunked", filename: "x.pcap", size: 1024, ok: true},
		{name: "over limit chunked", filename: "x.pcap", size: 1025},
		{name: "empty", filename: "x.pcap"},
		{name: "extension", filename: "x.txt", size: 1024},
		{name: "duplicate", filename: "x.pcap", size: 20, duplicate: true},
		{name: "truncated multipart", filename: "x.pcap", size: 20, truncate: true},
		{name: "canceled", filename: "x.pcapng", size: 20, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			part, err := mw.CreateFormFile("file", tc.filename)
			if err != nil {
				t.Fatal(err)
			}
			data := bytes.Repeat([]byte{42}, tc.size)
			part.Write(data)
			if tc.duplicate {
				part, _ = mw.CreateFormFile("file", "other.pcap")
				part.Write(data)
			}
			mw.Close()
			raw := body.Bytes()
			if tc.truncate {
				raw = raw[:len(raw)-8]
			}
			r := httptest.NewRequest(http.MethodPost, "/api/upload", bytes.NewReader(raw))
			r.ContentLength = -1
			r.Header.Set("Content-Type", mw.FormDataContentType())
			if tc.cancel {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			f, header, err := receiveCaptureUpload(httptest.NewRecorder(), r, "", 1024)
			if (err == nil) != tc.ok {
				t.Fatalf("success=%v, error=%v", tc.ok, err)
			}
			if f != nil {
				got, readErr := io.ReadAll(f)
				info, _ := f.Stat()
				if readErr != nil || !bytes.Equal(got, data) || header.Size != int64(tc.size) || info.Mode().Perm() != 0600 {
					t.Errorf("upload bytes, size or private permissions differ")
				}
				f.Close()
				os.Remove(f.Name())
			}
			entries, err := os.ReadDir(tmp)
			if err != nil || len(entries) != 0 {
				t.Fatalf("temporary uploads leaked: %v %v", entries, err)
			}
		})
	}
}

func TestCaptureUploadRequestCap(t *testing.T) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreateFormFile("file", "x.pcap")
	part.Write([]byte{1})
	mw.Close()
	r := httptest.NewRequest(http.MethodPost, "/api/upload", bytes.NewReader(body.Bytes()))
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Content-Length", "999999999")
	r.ContentLength = 999999999
	f, _, err := receiveCaptureUpload(httptest.NewRecorder(), r, "", 1024)
	if f != nil {
		f.Close()
		os.Remove(f.Name())
	}
	if err == nil {
		t.Fatal("oversized declared request accepted")
	}
	r = httptest.NewRequest(http.MethodPost, "/api/upload", io.MultiReader(bytes.NewReader(body.Bytes()), bytes.NewReader(make([]byte, uploadFormOverhead+1024))))
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.ContentLength = -1
	f, _, err = receiveCaptureUpload(httptest.NewRecorder(), r, "", 1024)
	if f != nil {
		f.Close()
		os.Remove(f.Name())
	}
	if err == nil {
		t.Fatal("oversized chunked epilogue accepted")
	}
}
