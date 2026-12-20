/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/internal/httputil"
	"github.com/dreadl0ck/netcap/types"
)

type writeTrace struct {
	mu       sync.Mutex
	start    time.Time
	elapsed  []int64
	writes   uint32
	overflow uint32
}

func (t *writeTrace) record(info httptrace.WroteRequestInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ns := max(int64(1), time.Since(t.start).Nanoseconds())
	if info.Err == nil {
		t.writes++
	} else {
		ns = -ns
	}
	if len(t.elapsed) < 64 {
		t.elapsed = append(t.elapsed, ns)
	} else {
		t.overflow++
	}
}

func (t *writeTrace) snapshot(r *types.HTTP) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r.TransportWrites, r.TransportWriteOverflow = t.writes, t.overflow
	r.TransportWriteNS = append([]int64(nil), t.elapsed...)
}

// netcapTransport contains the transport and target of the reverse proxy.
type netcapTransport struct {
	proxyName string
	rt        http.RoundTripper
	targetURL *url.URL
	proxy     *reverseProxy
}

// RoundTrip implements the http.Transport interface.
func (t *netcapTransport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	// set basic auth on request if present
	if t.targetURL.User != nil {
		pass, ok := t.targetURL.User.Password()
		if ok {
			req.SetBasicAuth(t.targetURL.User.Username(), pass)
		}
	}

	// rewrite the host header
	req.Host = t.targetURL.Host
	req.Header.Set("Host", t.targetURL.Host)

	if flagDebug {
		dumpHTTPRequest(req, t.proxyName)
	}

	// Request Tracing
	// collects timing information for TLS, DNS and connection stats
	var (
		startTime         = time.Now()
		tlsHandShakeStart time.Time
		dnsStart          time.Time

		// when tracing is enabled, these additional parameters will be made available on the HTTP audit records
		firstResponseByteDuration time.Duration
		dnsResolvedDuration       time.Duration
		tlsHandshakeDuration      time.Duration
		destIP                    string
	)

	if flagTrace {
		// create http client trace
		trace := &httptrace.ClientTrace{
			GotConn: func(connInfo httptrace.GotConnInfo) {
				destIP = connInfo.Conn.RemoteAddr().String()
			},
			TLSHandshakeStart: func() {
				tlsHandShakeStart = time.Now()
			},
			TLSHandshakeDone: func(t tls.ConnectionState, e error) {
				// TODO: add tls information to HTTP audit record + JA4 fingerprinting
				// fmt.Println("TLSHandshakeDone", t, e)
				tlsHandshakeDuration = time.Since(tlsHandShakeStart)
			},
			DNSDone: func(d httptrace.DNSDoneInfo) {
				// fmt.Println("DNSDone", d)
				dnsResolvedDuration = time.Since(dnsStart)
			},
			DNSStart: func(info httptrace.DNSStartInfo) {
				dnsStart = time.Now()
			},
			GotFirstResponseByte: func() {
				firstResponseByteDuration = time.Since(startTime)
			},
		}

		// add tracing context
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}

	var attempt uint32
	var writes *writeTrace
	var exchangeID string
	var started time.Time
	parent, _ := req.Context().Value(inboundKey{}).(string)
	writeAttempt := func(r *types.HTTP, outcome string) error {
		if t.proxy.run != nil {
			r.Timestamp = started.UnixNano()
			r.DoneAfter = time.Since(started).Nanoseconds()
			r.Method, r.URL = req.Method, req.URL.EscapedPath()
			r.ExchangeRole, r.ExchangeID, r.AttemptIndex = "upstream", exchangeID, attempt
			writes.snapshot(r)
			r.AttemptOutcome, r.LinkStatus = outcome, "unknown"
			if parent != "" {
				r.ForwardedFrom, r.LinkStatus, r.LinkSource = parent, "verified", "net-proxy"
			}
		}
		return t.proxy.writeHTTP(r)
	}

makeHTTPRequest:
	outbound := req
	if t.proxy.run != nil {
		attempt++
		started, exchangeID = time.Now(), t.proxy.run.Next()
		writes = &writeTrace{start: started}
		trace := &httptrace.ClientTrace{WroteRequest: writes.record}
		outbound = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}
	// start round trip
	resp, err = t.rt.RoundTrip(outbound)
	if err != nil {
		if t.proxy.run != nil {
			err = errors.Join(err, writeAttempt(&types.HTTP{}, "transport-error"))
		}
		return nil, err
	}

	// calculate time delta of the initial request
	delta := time.Since(startTime)

	// handle redirect and special status codes
	switch resp.StatusCode {
	// handle redirects
	case http.StatusFound:
		if t.proxy.run != nil {
			if err := writeAttempt(&types.HTTP{StatusCode: int32(resp.StatusCode), Proto: resp.Proto}, "redirect"); err != nil {
				httputil.DrainAndClose(resp.Body)
				return nil, err
			}
			if attempt >= 10 {
				httputil.DrainAndClose(resp.Body)
				return nil, errors.New("upstream redirect limit")
			}
		}

		// get new location
		newLoc := resp.Header.Get("Location")

		// modify request
		req.URL.Path = newLoc

		proxyLog.Info(t.proxyName+" proxy got a redirect.",
			zap.String("newLocation", newLoc),
		)

		// drain and close the intermediate redirect response body so that the
		// underlying connection can be reused for the follow-up request. Without
		// this the body would leak and keep-alive would be defeated on every 302.
		httputil.DrainAndClose(resp.Body)

		// try again
		goto makeHTTPRequest
	}

	// collect the cookies for both request and response
	var (
		// TODO: include these into created HTTP audit record
		reqCookies []string
		resCookies []string
	)
	for _, cookie := range req.Cookies() {
		reqCookies = append(reqCookies, cookie.String())
	}

	for _, cookie := range resp.Cookies() {
		resCookies = append(resCookies, cookie.String())
	}

	// read the raw bytes of the response body
	// to set content length manually in case the value in the header is wrong.
	// the original body is replaced below with a NopCloser wrapping the buffered
	// bytes. the underlying ReadCloser must still be closed explicitly so that
	// the default Transport can return the TCP connection to its pool; the
	// ReverseProxy downstream will only ever close the substituted NopCloser.
	origBody := resp.Body
	rawbody, err := ioutil.ReadAll(origBody)
	if err != nil {
		// partially-read body: drain whatever is left and close so we do not
		// leak the connection / FD on transient read errors.
		httputil.DrainAndClose(origBody)
		if t.proxy.run != nil {
			err = errors.Join(err, writeAttempt(&types.HTTP{StatusCode: int32(resp.StatusCode), Proto: resp.Proto}, "read-error"))
		}
		return nil, err
	}
	// full body read to EOF; close the original ReadCloser to release the conn.
	_ = origBody.Close()

	if len(rawbody) != 0 {
		// restore resp body or dumping it will fail later
		var b bytes.Buffer

		b.Write(rawbody)
		resp.Body = ioutil.NopCloser(&b)

		// set content length manually in case the service did not
		resp.ContentLength = int64(len(rawbody))
	}

	if len(rawbody) != 0 {
		// restore resp body or dumping it will fail later
		var b bytes.Buffer

		b.Write(rawbody)
		resp.Body = ioutil.NopCloser(&b)

		// set content length manually in case the service did not
		resp.ContentLength = int64(len(rawbody))
	}

	if flagDebug {
		dumpHTTPResponse(resp, t.proxyName, rawbody)
	}

	sourceIP := req.RemoteAddr
	if sourceIP == "" {
		sourceIP = getIPAdress(req)
	}

	// create HTTP audit record and populate it with data
	// from both http.Request and http.Response
	r := &types.HTTP{
		Timestamp: startTime.UnixNano(),

		// Request information
		// ReqCookies:         reqCookies,
		Proto:              req.Proto,
		Method:             req.Method,
		Host:               req.URL.Host,
		UserAgent:          req.UserAgent(),
		Referer:            req.Referer(),
		ReqContentLength:   int32(req.ContentLength),
		ContentType:        req.Header.Get("Content-Type"),
		URL:                req.URL.String(),
		ReqContentEncoding: req.Header.Get("Content-Encoding"),

		// Response information
		ResContentLength:   int32(resp.ContentLength),
		StatusCode:         int32(resp.StatusCode),
		ResContentEncoding: resp.Header.Get("Content-Encoding"),
		ServerName:         resp.Header.Get("Server"),

		ResContentType: resp.Header.Get("Content-Type"),
		DoneAfter:      delta.Nanoseconds(),

		// Address information
		SrcIP: sourceIP,

		// available when tracing is enabled
		DstIP:          destIP,
		DNSDoneAfter:   dnsResolvedDuration.Nanoseconds(),
		TLSDoneAfter:   tlsHandshakeDuration.Nanoseconds(),
		FirstByteAfter: firstResponseByteDuration.Nanoseconds(),
	}

	if err = writeAttempt(r, "response"); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

func (p *reverseProxy) writeHTTP(r *types.HTTP) error {
	var err error
	if p.run == nil {
		err = p.writer.Write(r)
	} else {
		err = p.run.Write(r, p.writer.Write)
	}
	if err != nil {
		return fmt.Errorf("write HTTP audit: %w", err)
	}

	// dump as JSON if configured
	if flagDump {
		j, errJSON := r.JSON()
		if errJSON != nil {
			return errJSON
		}

		// pretty print if configured
		if flagDumpFormatted {
			var b bytes.Buffer

			err = json.Indent(&b, []byte(j), "", " ")
			if err != nil {
				return err
			}

			fmt.Println(b.String())
		} else {
			fmt.Println(j)
		}
	}

	return nil
}
