package webui

import (
	"context"
	"net/http"
	"strings"
	"time"

	netfilter "github.com/dreadl0ck/netcap/internal/filter"
)

var hostedAuditTimeout = 30 * time.Second

func checkVisitorFilter(r *http.Request) error {
	if expression := r.URL.Query().Get("filter"); expression != "" {
		return netfilter.CheckInteractive(expression)
	}
	return nil
}

// boundAuditRequest limits the filter and the run time of a hosted record
// scan. Followers wait for new records and have their own limits.
func (s *Server) boundAuditRequest(w http.ResponseWriter, r *http.Request) (*http.Request, context.CancelFunc, bool) {
	if !s.isServiceMode {
		return r, func() {}, true
	}
	if err := checkVisitorFilter(r); err != nil {
		http.Error(w, "Invalid filter expression: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	if strings.HasSuffix(r.URL.Path, "/follow") {
		return r, func() {}, true
	}
	deadline := time.Now().Add(hostedAuditTimeout)
	// Leaves time to report the end; a client that does not read is cut off.
	_ = http.NewResponseController(w).SetWriteDeadline(deadline.Add(5 * time.Second))
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	return r.WithContext(ctx), cancel, true
}
