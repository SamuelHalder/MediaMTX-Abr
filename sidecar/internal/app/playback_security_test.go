package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHLSKeyRotationAndCORS(t *testing.T) {
	h := newHarness(t, nil, fast)
	rotate := func() playbackPolicy {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, origin+"/api/v1/playback-security",
			strings.NewReader(`{"domains":["player.example.com"],"rotate":true}`))
		req.Header.Set("Content-Type", "application/json")
		h.srv.playbackSecurityPut(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("rotation: %d %s", w.Code, w.Body)
		}
		p, err := h.srv.playbackPolicy(t.Context())
		if err != nil || p.Key == "" {
			t.Fatalf("could not load key: %v", err)
		}
		return p
	}
	first := rotate()
	old := first.token("test")
	next := rotate()
	fresh := next.token("test")
	for _, tc := range []struct {
		name, method, path, key, origin, site string
		ok                                    bool
		code                                  int
	}{
		{"fresh", http.MethodGet, "test", fresh, "https://player.example.com", "cross-site", true, http.StatusOK},
		{"revoked", http.MethodGet, "test", old, "", "", false, http.StatusForbidden},
		{"other stream", http.MethodGet, "test", next.token("other"), "", "", false, http.StatusForbidden},
		{"missing", http.MethodGet, "test", "", "", "", false, http.StatusForbidden},
		{"unlisted", http.MethodGet, "test", fresh, "https://other.example.com", "cross-site", false, http.StatusForbidden},
		{"no CORS", http.MethodGet, "test", fresh, "", "cross-site", false, http.StatusForbidden},
		{"preflight", http.MethodOptions, "test", "", "https://player.example.com", "cross-site", false, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, origin+"/abr/test/v0_1.ts", nil)
			if tc.key != "" {
				req.URL.RawQuery = "playback_key=" + tc.key
			}
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", tc.site)
			_, ok := h.srv.authorizeHLS(w, req, tc.path)
			if ok != tc.ok || w.Code != tc.code {
				t.Fatalf("authorization: %v %d %s", ok, w.Code, w.Body)
			}
			if (tc.ok || tc.method == http.MethodOptions) && w.Header().Get("Access-Control-Allow-Origin") != tc.origin {
				t.Fatal("missing CORS header")
			}
		})
	}
	w := httptest.NewRecorder()
	h.srv.playbackSecurityGet(w, httptest.NewRequest(http.MethodGet, origin+"/api/v1/playback-security", nil))
	if !json.Valid(w.Body.Bytes()) || strings.Contains(w.Body.String(), next.Key) {
		t.Fatal("admin response exposed the signing key")
	}
}
