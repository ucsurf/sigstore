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
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

func TestReadResponseBodyLimit(t *testing.T) {
	ok := &http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("a", maxResponseBodySize)))}
	if _, err := readResponseBody(ok); err != nil {
		t.Fatalf("body at the limit should be accepted: %v", err)
	}
	big := &http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("a", maxResponseBodySize+1)))}
	if _, err := readResponseBody(big); err == nil {
		t.Fatal("expected an error for a body over the limit")
	}
}

func TestSanitizeForDisplay(t *testing.T) {
	got := sanitizeForDisplay("code\x1b]8;;http://evil\x07X\r\n\xff")
	if strings.ContainsAny(got, "\x1b\x07\r\n") {
		t.Fatalf("control characters were not removed: %q", got)
	}
	if !strings.Contains(got, "\uFFFD") {
		t.Fatalf("invalid UTF-8 was not replaced: %q", got)
	}
	long := sanitizeForDisplay(strings.Repeat("é", maxDisplayLength))
	if len(long) > maxDisplayLength+3 || !strings.HasSuffix(long, "...") {
		t.Fatalf("long text was not truncated: %d bytes", len(long))
	}
	if !strings.HasPrefix(long, "é") || strings.Contains(long, "\uFFFD") {
		t.Fatal("truncation split a UTF-8 sequence")
	}
}

func TestCheckEndpoint(t *testing.T) {
	for _, ok := range []string{
		"https://oauth2.sigstore.dev/auth/device/token",
		"http://127.0.0.1:5556/token",
		"http://[::1]/token",
		"http://localhost:8080/token",
	} {
		if err := checkEndpoint(ok); err != nil {
			t.Errorf("checkEndpoint(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"http://oauth2.example.com/token",
		"http://10.0.0.1/token",
		"ftp://oauth2.example.com/token",
		"https:///token",
		"/token",
		"://bad",
	} {
		if err := checkEndpoint(bad); err == nil {
			t.Errorf("checkEndpoint(%q) = nil, want an error", bad)
		}
	}
}

func newDeviceFlowTest(t *testing.T) (*testDriver, *DeviceFlowTokenGetter, *oidc.Provider, *[]time.Duration) {
	t.Helper()
	td := &testDriver{respCh: make(chan any, 8), t: t}
	ts := httptest.NewServer(http.HandlerFunc(td.handler))
	t.Cleanup(ts.Close)
	var sleeps []time.Duration
	dtg := &DeviceFlowTokenGetter{
		MessagePrinter: td.writeMsg,
		Sleeper:        func(d time.Duration) { sleeps = append(sleeps, d) },
		Issuer:         ts.URL,
	}
	p, err := oidc.NewProvider(context.Background(), ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	return td, dtg, p, &sleeps
}

func TestDeviceFlowStopsWhenCodeExpires(t *testing.T) {
	td, dtg, p, sleeps := newDeviceFlowTest(t)
	td.respCh <- deviceResp{UserCode: "u", DeviceCode: "d", VerificationURI: "uri", Interval: 5, ExpiresIn: 10}
	for i := 0; i < 3; i++ {
		td.respCh <- tokenResponse("", "authorization_pending")
	}
	_, err := dtg.deviceFlow(p, "sigstore", "")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected an expiry error, got %v", err)
	}
	if len(*sleeps) != 2 {
		t.Fatalf("expected 2 polling sleeps within expires_in, got %d", len(*sleeps))
	}
}

func TestDeviceFlowSanitizesServerText(t *testing.T) {
	td, dtg, p, _ := newDeviceFlowTest(t)
	td.respCh <- deviceResp{UserCode: "AB\x1b[2J", DeviceCode: "d", VerificationURIComplete: "https://x/\x1b]0;t\x07", Interval: 1}
	td.respCh <- tokenResponse("", "weird\x1b[31m")
	_, err := dtg.deviceFlow(p, "sigstore", "")
	if err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("expected a sanitized error, got %q", err)
	}
	if strings.Contains(td.msgs[0], "\x1b") || strings.Contains(td.msgs[0], "\x07") {
		t.Fatalf("message shows control characters: %q", td.msgs[0])
	}
}

func TestDeviceFlowRejectsOversizedResponse(t *testing.T) {
	td, dtg, p, _ := newDeviceFlowTest(t)
	td.respCh <- map[string]string{"device_code": strings.Repeat("a", maxResponseBodySize)}
	if _, err := dtg.deviceFlow(p, "sigstore", ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected an oversized response error, got %v", err)
	}
}

func TestClientCredentialsRefusesCleartextTokenEndpoint(t *testing.T) {
	d := &DefaultFlowClientCredentials{codeURL: "http://oauth2.example.invalid/token"}
	_, err := d.clientCredentialsFlow(nil, "id", "secret", "")
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("expected the cleartext endpoint to be refused, got %v", err)
	}
}
