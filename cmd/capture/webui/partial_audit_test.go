package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func TestFinalizedConnectionScanAboveLegacyLimit(t *testing.T) {
	const n = 200_000
	dir := t.TempDir()
	rows := make([]proto.Message, n)
	padding := strings.Repeat("fixture", 60)
	for i := range rows {
		rows[i] = &types.Connection{TimestampFirst: int64(n - i), Sni: padding}
	}
	path := writeTimelineAuditFile(t, dir, "Connection", types.Type_NC_Connection, rows)
	page := func(sort string, offset int) string {
		w := httptest.NewRecorder()
		q := fmt.Sprintf("/stream?full=true&fields=TimestampFirst&limit=2&offset=%d%s", offset, sort)
		HandleAuditStream(w, httptest.NewRequest(http.MethodGet, q, nil).WithContext(t.Context()), path, "Connection")
		return w.Body.String()
	}
	if got := page("", 0); !strings.Contains(got, "decoded audit scan exceeds 64 MiB") {
		t.Fatalf("unsealed archive: %s", got)
	}
	capture, err := evidence.NewCapture(t.Context(), dir, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.Close("done", n, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := capture.SealAuditStages([]evidence.AuditStage{{Type: "Connection", Stage: "aggregate", State: "sealed", Coverage: "complete", Records: n, Files: []evidence.SealedAuditFile{{Name: filepath.Base(path)}}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := capture.MarkAuditOutputReady(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sort  string
		first int
	}{{"", 500}, {"&sort=asc", 199501}, {"&sort=desc", 500}, {"&sort=storage", 500}} {
		got := page(tc.sort, 199500)
		if !strings.Contains(got, fmt.Sprintf(`"TimestampFirst":%d}`, tc.first)) || strings.Count(got, "event: record\n") != 2 || !strings.Contains(got, "event: complete\n") {
			t.Fatalf("%s: %s", tc.sort, got)
		}
	}
	if err := os.Truncate(path, 8); err != nil {
		t.Fatal(err)
	}
	if got := page("", 0); !strings.Contains(got, "verify finalized Connection audit") || strings.Contains(got, "event: complete") {
		t.Fatalf("tampered archive: %s", got)
	}
}

func partialAuditFixture(t *testing.T, service bool) (http.Handler, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	file := writeTimelineAuditFile(t, directory, "Connection", types.Type_NC_Connection, []proto.Message{&types.Connection{SrcIP: "192.0.2.1", CommunityID: "1:fixture-a"}, &types.Connection{SrcIP: "192.0.2.2", CommunityID: "1:fixture-b"}})
	capture, err := evidence.NewCapture(context.Background(), directory, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	capture.CoverageError(errors.New("partial input"))
	if err := capture.Close("partial", 2, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := capture.SealAuditStages([]evidence.AuditStage{{Type: "Connection", Stage: "aggregate", State: "sealed", Coverage: "partial", Reason: "partial input", Records: 2, Files: []evidence.SealedAuditFile{{Name: filepath.Base(file)}}}, {Type: "TCP", Stage: "packet", State: "sealed", Coverage: "partial"}, {Type: "HTTP", Stage: "application", State: "failed", Coverage: "partial", Reason: "parser pressure"}}, nil); err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := evidence.ReadAuditStage(directory, capture.RunID(), "Connection", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{outDir: directory, activeInputFile: "input", inputFiles: []string{"input"}, fileOutputDirs: map[string]string{"input": directory}, fileIDToPath: map[string]string{"owned": "input"}, fileErrors: map[string]FileError{"input": {Error: "analysis incomplete"}}}
	if service {
		s.isServiceMode = true
		s.sessionManager = NewSessionManager(10, 60, 10)
		s.sessionManager.AddSession(&SessionInfo{SessionID: "owned", InputFile: "input", OutputDir: directory, Status: StatusFailed, ErrorMessage: "analysis incomplete", IsPreloaded: true})
	}
	handler := s.captureSelectionMiddleware(http.HandlerFunc(s.handleAuditRecords))
	return handler, capture.RunID(), snapshot.Generation, file
}

type failedAuditFlush struct{ *httptest.ResponseRecorder }

func (failedAuditFlush) FlushError() error { return errors.New("fixture: client disconnected") }

func TestPartialAuditStopsAfterFailedFlush(t *testing.T) {
	handler, _, _, _ := partialAuditFixture(t, false)
	w := failedAuditFlush{httptest.NewRecorder()}
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true", nil))
	if body := w.Body.String(); strings.Count(body, "event: record\n") != 1 || strings.Contains(body, "event: complete\n") {
		t.Fatalf("stream continued after flush failure: %s", body)
	}
}

func TestPartialAuditCommunityFilterUsesVerifiedStream(t *testing.T) {
	handler, _, _, file := partialAuditFixture(t, false)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true&communityId=1:fixture-b", nil)
	handler.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 || strings.Count(body, "event: record\n") != 1 || !strings.Contains(body, "192.0.2.2") || !strings.Contains(body, "event: complete\n") {
		t.Fatalf("unexpected filtered sealed stream: %d %s", w.Code, body)
	}
	communityIndexCache.Lock()
	_, cached := communityIndexCache.files[file]
	communityIndexCache.Unlock()
	if cached {
		t.Fatal("sealed filtering built a path-based index")
	}
}

func TestPartialAuditCompletionHonorsVerificationCapacity(t *testing.T) {
	_, run, generation, file := partialAuditFixture(t, false)
	q := &sealedAuditQuery{Directory: filepath.Dir(file), RunID: run, Generation: generation, Stage: evidence.AuditStage{Type: "Connection"}}
	func() {
		for range 2 {
			select {
			case sealedAuditVerificationSlots <- struct{}{}:
				defer func() { <-sealedAuditVerificationSlots }()
			default:
				t.Fatal("expected two available verification slots")
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := q.verifyCompletion(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("final verification bypassed saturated admission: %v", err)
		}
	}()
	if err := q.verifyCompletion(t.Context()); err != nil {
		t.Fatalf("final verification did not recover: %v", err)
	}
}

func TestPartialAuditRejectsMislabeledSealedFile(t *testing.T) {
	directory := t.TempDir()
	file := writeTimelineAuditFile(t, directory, "Connection", types.Type_NC_UDP, []proto.Message{&types.UDP{SrcPort: 5353}})
	capture, err := evidence.NewCapture(t.Context(), directory, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.Close("partial", 1, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := capture.SealAuditStages([]evidence.AuditStage{{Type: "Connection", Stage: "aggregate", State: "sealed", Coverage: "partial", Records: 1, Files: []evidence.SealedAuditFile{{Name: filepath.Base(file)}}}}, nil); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true", nil)
	sealed, err := preparePartialAudit(r, captureSelection{RunID: capture.RunID(), OutputDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.close()
	w := httptest.NewRecorder()
	HandleAuditStream(w, withPartialAudit(r, sealed), file, "Connection")
	if body := w.Body.String(); !strings.Contains(body, "Audit header type does not match the sealed stage") || strings.Contains(body, "event: record\n") || strings.Contains(body, "event: complete\n") {
		t.Fatalf("mislabeled audit was served: %s", body)
	}
}

func TestPartialAuditReaderHonorsCancellationAfterVerification(t *testing.T) {
	_, run, _, file := partialAuditFixture(t, false)
	r := httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true", nil)
	sealed, err := preparePartialAudit(r, captureSelection{RunID: run, OutputDir: filepath.Dir(file)})
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.close()
	f := sealed.verifiedFile
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reader, err := sealed.openReader(ctx)
	if reader != nil {
		reader.Close()
	}
	if reader != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled sealed reader returned %v, %v", reader, err)
	}
	if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("verified descriptor was not closed: %v", err)
	}
}

func TestPartialAuditReaderRetainsVerifiedDescriptor(t *testing.T) {
	for _, replacement := range []string{"link", "larger"} {
		t.Run(replacement, func(t *testing.T) {
			_, run, _, file := partialAuditFixture(t, false)
			r := httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true", nil)
			sealed, err := preparePartialAudit(r, captureSelection{RunID: run, OutputDir: filepath.Dir(file)})
			if err != nil {
				t.Fatal(err)
			}
			defer sealed.close()
			if replacement == "link" {
				if err := os.Rename(file, file+".other"); err != nil {
					t.Fatal(err)
				}
				other := writeTimelineAuditFile(t, t.TempDir(), "Connection", types.Type_NC_Connection, []proto.Message{&types.Connection{SrcIP: "192.0.2.99"}})
				if err := os.Symlink(other, file); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Truncate(file, sealed.Stage.Files[0].Size+1); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			HandleAuditStream(w, withPartialAudit(r, sealed), file, "Connection")
			body := w.Body.String()
			if replacement == "link" {
				if strings.Count(body, "event: record\n") != 2 || !strings.Contains(body, "Sealed audit output changed during query") || strings.Contains(body, "event: complete\n") || strings.Contains(body, "192.0.2.99") {
					t.Fatalf("stream did not use the verified descriptor: %s", body)
				}
			} else if !strings.Contains(body, "event: error\n") || strings.Contains(body, "event: record\n") || strings.Contains(body, "event: complete\n") {
				t.Fatalf("replacement admitted into audit stream: %s", body)
			}
		})
	}
}

func TestPartialAuditAdmissionRequiresSealedExplicitQualifiedOutput(t *testing.T) {
	for _, service := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "service"}[service], func(t *testing.T) {
			handler, run, generation, file := partialAuditFixture(t, service)
			first := httptest.NewRecorder()
			const firstPath = "/api/audit/Connection/stream?sessionId=owned&allowPartial=true&limit=1"
			handler.ServeHTTP(first, httptest.NewRequest("GET", firstPath, nil))
			_, completion, _ := strings.Cut(first.Body.String(), "event: complete\ndata: ")
			var summary struct{ QueryGeneration string }
			if err := json.Unmarshal([]byte(completion), &summary); err != nil || summary.QueryGeneration == "" {
				t.Fatalf("missing query generation: %v, %s", err, first.Body)
			}
			next := "sessionId=owned&allowPartial=true&offset=1&runId=" + run + "&stageGeneration=" + generation + "&queryGeneration=" + summary.QueryGeneration
			func() {
				for range 2 {
					select {
					case sealedAuditVerificationSlots <- struct{}{}:
						defer func() { <-sealedAuditVerificationSlots }()
					default:
						t.Fatal("expected two available verification slots")
					}
				}
				for _, tc := range []struct {
					query string
					want  int
				}{{next, 429}, {next + "&fields=SrcIP", 409}} {
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/audit/Connection/stream?"+tc.query, nil))
					if w.Code != tc.want {
						t.Fatalf("saturated verification: got %d, want %d: %s", w.Code, tc.want, w.Body)
					}
				}
				// An initial page with no resolved run must acquire a slot before opening its manifest.
				r := httptest.NewRequest("GET", firstPath, nil)
				_, err := preparePartialAudit(r, captureSelection{OutputDir: t.TempDir()})
				w := httptest.NewRecorder()
				writeSelectionError(w, err)
				if w.Code != 429 {
					t.Fatalf("initial page bypassed manifest admission: %d %s", w.Code, w.Body)
				}
			}()
			for _, tc := range []struct {
				path, query string
				status      int
				records     int
			}{
				{"Connection", "sessionId=owned", 422, 0},
				{"Connection", "sessionId=owned&allowPartial=false", 422, 0},
				{"Connection", "allowPartial=true", 400, 0},
				{"Connection", "sessionId=owned&allowPartial=true&allowPartial=false", 400, 0},
				{"Connection", "sessionId=owned&allowPartial=true&limit=1", 200, 1},
				{"Connection", "sessionId=owned&allowPartial=true&offset=1", 409, 0},
				{"Connection", next, 200, 1},
				{"Connection", next + "&filter=true", 409, 0},
				{"Connection", next + "&fields=SrcIP", 409, 0},
				{"TCP", next, 409, 0},
				{"Connection", "sessionId=owned&allowPartial=true&stageGeneration=stale", 422, 0},
				{"Connection", "sessionId=owned&allowPartial=true&runId=stale", 409, 0},
				{"TCP", "sessionId=owned&allowPartial=true", 200, 0},
				{"HTTP", "sessionId=owned&allowPartial=true", 422, 0},
			} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/audit/"+tc.path+"/stream?"+tc.query, nil))
				if response.Code != tc.status {
					t.Fatalf("%s: status %d want %d: %s", tc.query, response.Code, tc.status, response.Body.String())
				}
				if tc.status == 200 {
					body := response.Body.String()
					if strings.Count(body, "event: record\n") != tc.records || !strings.Contains(body, `"coverage":"partial"`) || !strings.Contains(body, `"stageGeneration":"`+generation+`"`) || !strings.Contains(body, `"runId":"`+run+`"`) || strings.Contains(body, "event: error") {
						t.Fatal("partial output lost coverage/generation", body)
					}
				}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/secrets?sessionId=owned&allowPartial=true", nil))
			if response.Code != 400 {
				t.Fatal("partial opt-in bypassed unrelated route admission", response.Code)
			}
			if err := os.WriteFile(file, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/audit/Connection/stream?"+next+"&fields=SrcIP", nil))
			if response.Code != 409 {
				t.Fatalf("changed projection should be rejected before verifying the audit file: %d %s", response.Code, response.Body.String())
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/audit/Connection/stream?sessionId=owned&allowPartial=true&runId="+url.QueryEscape(run), nil))
			if response.Code != 422 {
				t.Fatal("changed audit file was readable", response.Code, response.Body.String())
			}
		})
	}
}
