/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package webui

import (
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	netcapmcp "github.com/dreadl0ck/netcap/internal/mcp"
)

// EnvMCPAdminToken is the env-var name that gates the /mcp endpoint in
// service mode. When unset (or empty), /mcp is not mounted at all and
// HTTP requests to it return 404. Operators of try.netcap.io set this
// to enable admin-only MCP access.
const EnvMCPAdminToken = "NETCAP_MCP_ADMIN_TOKEN"

// SetMCPAdminToken pins this instance's credential before Start. Empty disables MCP.
func (s *Server) SetMCPAdminToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mcpAdminToken = &token
}

func (s *Server) mcpAdminCredential() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.mcpAdminToken != nil {
		return *s.mcpAdminToken
	}
	return os.Getenv(EnvMCPAdminToken)
}

// mountMCP attaches the MCP streamable-HTTP handler at /mcp on the given
// mux, behind admin-token authentication. The token is read from the
// EnvMCPAdminToken environment variable. If empty, this is a no-op and
// /mcp remains unmapped (so an unprotected endpoint can never accidentally
// be served).
//
// The MCP server tools are thin shims that talk to this same webui over
// loopback. We pass loopbackBase so a single physical webui instance can
// service browser users and MCP calls; loopback calls retain API authentication.
func (s *Server) mountMCP(mux *http.ServeMux, loopbackBase string) {
	token := s.mcpAdminCredential()
	if token == "" {
		return
	}

	resolved := loopbackize(loopbackBase)
	mcpLog := log.New(log.Writer(), "[MCP] ", log.LstdFlags|log.Lmicroseconds)
	allowFetch := s.operatorNetworkAllowed()
	backendToken := token
	if !s.isServiceMode {
		backendToken = s.LocalAccessToken()
	}
	srv, err := netcapmcp.New(netcapmcp.Options{
		BaseURL:      resolved,
		AdminToken:   token,
		BackendToken: backendToken,
		Logger:       mcpLog,
		AllowNetwork: allowFetch,
	})
	if err != nil {
		log.Printf("[MCP] Failed to construct server: %v (endpoint not mounted)", err)
		return
	}
	s.mu.Lock()
	s.mcpCleanup = srv.Close
	s.mu.Unlock()

	// Streamable HTTP exposes both POST and GET on /mcp (SSE for server
	// notifications). Mount both the bare path and the trailing-slash
	// variant so the transport's internal routing works.
	transport := srv.HTTPHandler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Capture analysis and rule operations can legitimately run longer than
		// the web UI's default write timeout.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		transport.ServeHTTP(w, r)
	})
	mux.Handle("/mcp", handler)
	mux.Handle("/mcp/", handler)

	// Prometheus scrape endpoint, also admin-token protected via the
	// same adminAuth wrapper installed on /mcp itself. Operators who
	// run a separate scraper inside the trust boundary just need to
	// include the bearer token.
	mux.Handle("/mcp/metrics", srv.AuthedMetricsHandler())

	log.Printf("[MCP] Admin endpoint registered at /mcp (loopback=%s, token fingerprint=%s)",
		resolved, srv.TokenFingerprint())
}

// loopbackize rewrites a public bind URL into one safe for self-loopback
// HTTP calls (the MCP tools connect back to this same server). If the
// URL's host is 0.0.0.0, :: or empty, swap it for 127.0.0.1. Anything
// else (a specific IP, "localhost", a hostname) is left intact.
func loopbackize(base string) string {
	const httpPrefix = "http://"
	if !strings.HasPrefix(base, httpPrefix) {
		return base
	}
	hostport := strings.TrimPrefix(base, httpPrefix)

	// "":8080 — no host part at all (very common: addr=":8080").
	if strings.HasPrefix(hostport, ":") {
		return httpPrefix + "127.0.0.1" + hostport
	}

	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		// Malformed; best-effort return unchanged.
		return base
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return httpPrefix + net.JoinHostPort(host, port)
}
