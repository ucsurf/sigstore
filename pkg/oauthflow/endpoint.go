//
// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oauthflow

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// maxResponseBodySize bounds how much of an OAuth endpoint response is read
	// into memory. It matches the limit pkg/oauth/internal applies to token
	// responses.
	maxResponseBodySize = 1 << 20

	// maxDisplayLength bounds how much server-provided text is echoed in errors
	// and messages.
	maxDisplayLength = 512

	// requestTimeout bounds every request the device and client credentials
	// flows send, so an endpoint that stops responding cannot stall the flow.
	requestTimeout = 30 * time.Second
)

// flowHTTPClient is used for every request in this package's flows.
var flowHTTPClient = &http.Client{Timeout: requestTimeout}

// readResponseBody reads at most maxResponseBodySize bytes of resp.Body and
// fails if the body is larger.
func readResponseBody(resp *http.Response) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("unable to read response body: %w", err)
	}
	if len(b) > maxResponseBodySize {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxResponseBodySize)
	}
	return b, nil
}

// statusError reports a non-OK response without echoing an unbounded or
// terminal-altering body.
func statusError(resp *http.Response, body []byte) error {
	return fmt.Errorf("%s: %s", resp.Status, sanitizeForDisplay(string(body)))
}

// sanitizeForDisplay makes server-provided text safe to print: invalid UTF-8
// and control characters (including terminal escape sequences) are replaced,
// and the result is truncated to maxDisplayLength bytes.
func sanitizeForDisplay(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	truncated := false
	if len(s) > maxDisplayLength {
		cut := maxDisplayLength
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
		truncated = true
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
	if truncated {
		s += "..."
	}
	return s
}

// checkEndpoint refuses endpoints that would send credentials, device codes or
// PKCE verifiers in cleartext. Plain HTTP is accepted only for loopback hosts.
func checkEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint %q: %w", sanitizeForDisplay(endpoint), err)
	}
	switch {
	case u.Scheme == "https" && u.Host != "":
		return nil
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("refusing to use endpoint %q: only HTTPS (or HTTP to a loopback address) is allowed", sanitizeForDisplay(endpoint))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
