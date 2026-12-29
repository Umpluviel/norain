package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestUpgradeLatestOrdering(t *testing.T) {
	for _, tc := range []struct{ current, tag, status string }{
		{"3.0.1", "3.2.0", "optional"},
		{"3.0.2-dev.2", "3.2.0", "optional"},
		{"3.2.0", "3.2.0", "current"},
		{"3.2.0", "4.0.0", "optional"},
		{"3.0.2-dev.3", "3.0.1", "current"},
		{"3.0.2-dev.3", "v3.0.2", "optional"},
		{"3.0.2+build.1", "3.0.2", "current"},
		{"3.0.2", "3.0.2", "current"},
		{"3.2.9", "3.2.10", "optional"},
		{"3.9.99", "v3.10.0", "optional"},
		{"3.10.0", "3.9.99", "current"},
		{"3.4.0", "2.99.99", "current"},
		{"3.9.9", "4.0.0", "optional"},
		{"9.9.9", "v10.0.0", "optional"},
	} {
		r := compareRelease(tc.current, tc.tag, "")
		if r.Status != tc.status || r.Current != tc.current || r.Tag != tc.tag || r.Latest != strings.TrimPrefix(tc.tag, "v") {
			t.Errorf("%s -> %s expected %s, got %+v", tc.current, tc.tag, tc.status, r)
		}
	}
	for _, tag := range []string{"", "v", "V4.0.0", "4", "4.0", "4.0.0.0", "4.0.0-dev.1", "4.0.0+x", "04.0.0", "4.00.0", "+4.0.0", "4.-1.0", "4.0.0/", "v4.0.0\n", "18446744073709551616.0.0"} {
		if got := compareRelease(version, tag, "<!-- norain-update: required -->"); got != (latestReport{Current: version, Status: "unavailable"}) {
			t.Errorf("accepted invalid tag %q: %+v", tag, got)
		}
	}
}

func TestUpgradeLatestPublisherPolicy(t *testing.T) {
	const required = "<!-- norain-update: required -->"
	const optional = "<!-- norain-update: optional -->"
	for _, tc := range []struct{ name, current, tag, notes, want string }{
		{"patch required", "3.3.0", "v3.3.1", required, "required"},
		{"major optional", "3.3.0", "4.0.0", optional, "optional"},
		{"major required", "3.3.0", "4.0.0", required, "required"},
		{"release over preview", "3.3.0-dev.1", "3.3.0", "\ufeff\r\n" + required + "\r\n\r\n更新说明", "required"},
		{"same stable", "3.3.0", "3.3.0", required, "current"},
		{"older stable", "3.3.0", "3.2.0", required, "current"},
		{"draft example", "3.3.0", "4.0.0", "版本说明\n" + required, "optional"},
		{"ordinary text", "3.3.0", "4.0.0", "必要更新 required", "optional"},
		{"bad header", "3.3.0", "4.0.0", required + " extra", "optional"},
		{"unknown policy", "3.3.0", "4.0.0", "<!-- norain-update: force -->", "optional"},
		{"conflicting", "3.3.0", "4.0.0", required + "\n" + optional, "optional"},
		{"duplicate", "3.3.0", "4.0.0", required + "\n" + required, "optional"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := compareRelease(tc.current, tc.tag, tc.notes).Status; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

type latestTransport func(*http.Request) (*http.Response, error)

func (f latestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpgradeLatestCommand(t *testing.T) {
	// No network calls. Exercise the actual client and redirect policy.
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	var calls int
	var response string
	status := http.StatusOK
	http.DefaultTransport = latestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.URL.String() != "https://api.github.com/repos/Umpluviel/norain/releases/latest" ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || req.Body != nil {
			t.Fatal("unexpected request or credentials")
		}
		if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
			t.Error("unbounded version request")
		}
		if status == 0 {
			return nil, errors.New("network unavailable")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.org/other"}},
			ContentLength: -1, Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	invoke := func(flags ...string) string {
		t.Helper()
		calls = 0
		var out bytes.Buffer
		if err := profile("").upgrade(append([]string{"latest"}, flags...), &out); err != nil || calls != 1 {
			t.Fatalf("query returned %v after %d requests", err, calls)
		}
		return strings.TrimSpace(out.String())
	}
	fixture := func(tag string) string {
		return fmt.Sprintf(`{"tag_name":"%s","html_url":"https://github.com/Umpluviel/norain/releases/tag/%s","prerelease":false,"draft":false,"assets":[]}`, tag, tag)
	}
	for _, tc := range []struct{ tag, body, status, text string }{
		{"3.0.1", `"<!-- norain-update: required -->"`, "current", "无需更新"},
		{"v3.99.0", `"<!-- norain-update: required -->\r\n修复连接问题"`, "required", "必要更新"},
		{"v3.99.0", `"<!-- norain-update: optional -->"`, "optional", "可选更新"},
		{"4.0.0", `"<!-- norain-update: optional -->"`, "optional", "可选更新"},
		{"4.0.0", `null`, "optional", "可选更新"},
		{"4.0.0", "", "optional", "可选更新"},
	} {
		response = fixture(tc.tag)
		if tc.body != "" {
			response = strings.TrimSuffix(response, "}") + `,"body":` + tc.body + "}"
		}
		want := fmt.Sprintf(`{"current":"%s","latest":"%s","tag":"%s","status":"%s"}`, version, strings.TrimPrefix(tc.tag, "v"), tc.tag, tc.status)
		if got := invoke("-json"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
		if got := invoke(); !strings.Contains(got, tc.text) || !strings.Contains(got, version) ||
			strings.Contains(got, releasePage+tc.tag) != (tc.status != "current") {
			t.Errorf("unexpected notice %q", got)
		}
	}
	valid := strings.TrimSuffix(fixture("4.0.0"), "}") + `,"body":"<!-- norain-update: required -->"}`
	for _, tc := range []struct {
		code int
		body string
	}{
		{0, ""}, {302, valid}, {403, valid}, {404, valid}, {500, valid},
		{200, ""}, {200, valid + "{}"}, {200, valid + strings.Repeat(" ", releaseLimit)},
		{200, fixture("4.0.0-rc.1")}, {200, fixture("../another")},
		{200, strings.Replace(valid, "Umpluviel", "another", 1)},
		{200, strings.Replace(valid, "https://", "http://", 1)},
		{200, strings.Replace(valid, "false", "true", 1)},
		{200, strings.Replace(valid, `"draft":false`, `"draft":true`, 1)},
		{200, strings.Replace(valid, `"draft":false,`, "", 1)},
		{200, strings.Replace(valid, `"prerelease":false,`, "", 1)},
		{200, strings.Replace(valid, "false", "null", 1)},
		{200, strings.Replace(valid, `"draft":false`, `"draft":true,"draft":false`, 1)},
		{200, strings.Replace(valid, `"body":`, `"body":null,"body":`, 1)},
		{200, strings.Replace(valid, `"<!-- norain-update: required -->"`, "true", 1)},
	} {
		status, response = tc.code, tc.body
		if got := invoke("-json"); got != fmt.Sprintf(`{"current":"%s","status":"unavailable"}`, version) {
			t.Errorf("unsafe response with HTTP %d produced %q", status, got)
		}
		if got := invoke(); got != "" {
			t.Errorf("failed check displayed %q", got)
		}
	}
	status, calls = 0, 0
	if err := run(context.Background(), []string{"-dir", "", "-network", "invalid/name", "upgrade", "latest"}); err != nil || calls != 1 {
		t.Errorf("release check depends on profile: %v (%d requests)", err, calls)
	}
	if err := latestCommand([]string{"extra"}, io.Discard); err == nil || calls != 1 {
		t.Error("invalid command requested a release")
	}
}
