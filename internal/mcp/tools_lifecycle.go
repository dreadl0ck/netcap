/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// registerLifecycleTools registers session-lifecycle tools: delete a
// session and its artefacts; poll get_session_info on the server side
// so the LLM doesn't burn turns spinning on completed=false.
func (s *Server) registerLifecycleTools() error {
	tools := []server.ServerTool{
		{
			Tool: mcplib.NewTool("delete_session",
				mcplib.WithDescription(
					"Delete a terminal owned upload and its result artifacts in local or service mode. "+
						"Queued/running analyses, preloaded captures and external original files are protected. Retained MCP artifacts for that session are also removed."),
				mcplib.WithString("session_id",
					mcplib.Description("Owned upload analysis ID returned by ingest_pcap."),
					mcplib.Required()),
				mcplib.WithReadOnlyHintAnnotation(false),
				mcplib.WithDestructiveHintAnnotation(true),
				mcplib.WithIdempotentHintAnnotation(true),
				mcplib.WithOpenWorldHintAnnotation(false),
			),
			Handler: s.handleDeleteSession,
		},
		{
			Tool: mcplib.NewTool("wait_for_session",
				mcplib.WithDescription(
					"Poll get_session_info server-side until the session is completed "+
						"or the timeout elapses. Returns the final session_info payload "+
						"verbatim (so the LLM can read it without an extra round-trip). "+
						"Spares the LLM from burning conversation turns on polling loops."),
				mcplib.WithString("session_id",
					mcplib.Description("Session identifier."),
					mcplib.Required()),
				mcplib.WithNumber("timeout_seconds",
					mcplib.Description("Maximum time to wait (default 60, max 300)."),
					mcplib.Max(300)),
				mcplib.WithNumber("poll_interval_ms",
					mcplib.Description("How frequently to poll (default 500, min 100, max 5000)."),
					mcplib.Max(5000)),
				mcplib.WithReadOnlyHintAnnotation(true),
				mcplib.WithDestructiveHintAnnotation(false),
				mcplib.WithIdempotentHintAnnotation(true),
				mcplib.WithOpenWorldHintAnnotation(false),
			),
			Handler: s.handleWaitForSession,
		},
	}
	for _, t := range tools {
		if err := s.addTool(t); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleDeleteSession(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
	ref, err := s.requireSessionID(req)
	if err != nil {
		return errResult(err), nil
	}
	endpoint := "/api/try/session/" + url.PathEscape(ref.ID)
	body, dErr := s.deleteHTTPContext(ctx, endpoint)
	if dErr != nil {
		return errResult(fmt.Errorf("delete: %w", dErr)), nil
	}
	var deleted struct {
		SessionID string `json:"session_id"`
		Input     string `json:"input_file"`
	}
	_ = json.Unmarshal(body, &deleted)
	s.carve.DeleteSessions(ref.ID, deleted.SessionID, deleted.Input)
	return rawJSONResult(body), nil
}

// deleteHTTP issues a DELETE against the webui's loopback API.
func (s *Server) deleteHTTP(path string) (json.RawMessage, error) {
	return s.deleteHTTPContext(context.Background(), path)
}

func (s *Server) deleteHTTPContext(ctx context.Context, path string) (json.RawMessage, error) {
	c := s.newClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.BaseURL()+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	c.authorizeBackend(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DELETE %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, _ := readAllLimited(resp.Body, 1<<20)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("DELETE %s: %s: %s", path, resp.Status, truncate(string(body), 500))
	}
	return body, nil
}

func (s *Server) handleWaitForSession(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
	ref, err := s.requireSessionID(req)
	if err != nil {
		return errResult(err), nil
	}
	timeoutSec := req.GetInt("timeout_seconds", 60)
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	if timeoutSec > 300 {
		timeoutSec = 300
	}
	pollMs := req.GetInt("poll_interval_ms", 500)
	if pollMs < 100 {
		pollMs = 100
	}
	if pollMs > 5000 {
		pollMs = 5000
	}

	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	waitResult := func() *mcplib.CallToolResult {
		if err := ctx.Err(); err != nil {
			return errResult(err)
		}
		if waitCtx.Err() == nil {
			return nil
		}
		return jsonResult(map[string]any{
			"session_id": ref.ID,
			"completed":  false,
			"timed_out":  true,
			"note":       fmt.Sprintf("session did not complete within %ds; poll get_session_info or extend the timeout", timeoutSec),
		})
	}
	client := s.newClient()
	q := ref.sessionQueryParams()
	readiness := ref.sessionQueryParams()
	readiness.Set("view", "readiness")

	for {
		filesBody, filesErr := client.GetContext(waitCtx, "/api/files/input", readiness)
		if result := waitResult(); result != nil {
			return result, nil
		}
		if filesErr != nil {
			return errResult(fmt.Errorf("session files: %w", filesErr)), nil
		}

		row := findSessionRow(ref, filesBody)
		errMsg, logPath, fStatus, _ := sessionRowError(row)
		completed, _ := row["isCompleted"].(bool)
		completed = completed && errMsg == ""
		if completed {
			statusBody, statusErr := client.GetContext(waitCtx, "/api/status", q)
			if statusErr != nil {
				if result := waitResult(); result != nil {
					return result, nil
				}
				return errResult(fmt.Errorf("session status: %w", statusErr)), nil
			}
			statsBody, sErr := client.GetContext(waitCtx, "/api/audit-stats", q)
			if sErr != nil {
				if result := waitResult(); result != nil {
					return result, nil
				}
				return errResult(fmt.Errorf("audit-stats: %w", sErr)), nil
			}
			out := map[string]any{
				"session_id":   ref.ID,
				"completed":    true,
				"audit_stats":  json.RawMessage(statsBody),
				"capture_stat": json.RawMessage(statusBody),
			}
			if logPath != "" {
				out["error_log_path"] = logPath
			}
			if coverage, _ := row["coverage"].(string); coverage != "" {
				out["coverage"] = coverage
			}
			if fStatus != "" {
				out["status"] = fStatus
			}
			addSessionDPI(waitCtx, client, q, out)
			return jsonResult(out), nil
		}

		// Surface a failed status quickly without waiting for the deadline.
		if errMsg != "" {
			out := map[string]any{
				"session_id":     ref.ID,
				"completed":      false,
				"error":          errMsg,
				"error_log_path": logPath,
				"status":         fStatus,
			}
			result := jsonResult(out)
			result.IsError = true
			return result, nil
		}

		timer := time.NewTimer(time.Duration(pollMs) * time.Millisecond)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return waitResult(), nil
		case <-timer.C:
		}
	}
}
