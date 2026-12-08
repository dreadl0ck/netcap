package webui

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/analyst"
)

func TestAnalystFailureShowsOnlyRejectionReasons(t *testing.T) {
	rec := httptest.NewRecorder()
	analystFailure(rec, analyst.Reject("selected log lines unavailable"))
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "selected log lines unavailable") {
		t.Fatalf("rejection reason hidden: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	analystFailure(rec, errors.New("open /private/path/secret.log: denied"))
	if strings.Contains(rec.Body.String(), "/private/path") {
		t.Fatalf("internal error leaked: %q", rec.Body.String())
	}
}
