package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"mtxui/internal/audit"
	"mtxui/internal/liveproxy"
)

const playbackPolicyMeta = "hls_playback_policy"

type playbackPolicy struct {
	Domains []string `json:"domains"`
	Key     string   `json:"key,omitempty"`
}

type playbackLink struct {
	Public bool   `json:"public"`
	Name   string `json:"name"`
	HLS    string `json:"hls"`
	ABR    string `json:"abr,omitempty"`
}

func (s *Server) playbackPolicy(ctx context.Context) (playbackPolicy, error) {
	policy := playbackPolicy{Domains: []string{}}
	value, found, err := s.d.Store.Meta(ctx, playbackPolicyMeta)
	if err == nil && found {
		err = json.Unmarshal([]byte(value), &policy)
	}
	return policy, err
}

func (p playbackPolicy) token(path string) string {
	if p.Key == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(p.Key))
	_, _ = mac.Write([]byte(path))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

var playbackDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[0-9]{1,5})?$`)

func originHost(value string) string {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	return strings.ToLower(u.Host)
}

func (s *Server) playbackSecurityGet(w http.ResponseWriter, r *http.Request) {
	policy, err := s.playbackPolicy(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "Cannot read playback security settings.")
		return
	}
	streams, err := s.d.Store.Streams(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "Cannot read streams.")
		return
	}
	origin := s.d.Settings.ViewOrigin()
	if origin == "" {
		origin = s.d.Settings.Origin()
	}
	links := []playbackLink{}
	for _, stream := range streams {
		parts := strings.Split(stream.Name, "/")
		for i := range parts {
			parts[i] = url.PathEscape(parts[i])
		}
		path := strings.Join(parts, "/")
		suffix := ""
		if token := policy.token(stream.Name); token != "" {
			suffix = "?" + liveproxy.PlaybackToken + "=" + token
		}
		link := playbackLink{Name: stream.Name, Public: stream.Public, HLS: origin + "/api/v1/public/hls/" + path + "/index.m3u8" + suffix}
		if stream.ABREnabled {
			link.ABR = origin + "/abr/" + path + "/master.m3u8" + suffix
		}
		links = append(links, link)
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": policy.Domains, "keySet": policy.Key != "", "links": links})
}

func (s *Server) playbackSecurityPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domains []string `json:"domains"`
		Rotate  bool     `json:"rotate"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Domains) > 50 {
		writeError(w, http.StatusBadRequest, "invalid", "Enter up to 50 allowed domains.")
		return
	}
	domains := []string{}
	for _, entry := range req.Domains {
		domain := strings.ToLower(strings.TrimSpace(entry))
		if len(domain) > 253 || !playbackDomain.MatchString(domain) {
			writeError(w, http.StatusBadRequest, "invalid", "Enter domain names such as example.org or localhost:3000.")
			return
		}
		if !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	s.playbackPolicyMu.Lock()
	defer s.playbackPolicyMu.Unlock()
	policy, err := s.playbackPolicy(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "Cannot read playback security settings.")
		return
	}
	policy.Domains = domains
	if req.Rotate {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "Cannot generate a playback key.")
			return
		}
		policy.Key = base64.RawURLEncoding.EncodeToString(key)
	}
	value, err := json.Marshal(policy)
	if err == nil {
		err = s.d.Store.SetMeta(r.Context(), playbackPolicyMeta, string(value))
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "Cannot save playback security settings.")
		return
	}
	audit.Set(r.Context(), "playback.security.update", "hls", map[string]any{"domains": domains, "rotated": req.Rotate})
	w.WriteHeader(http.StatusNoContent)
}

// authorizeHLS checks CORS and the current URL token before any playlist or bytes are served.
func (s *Server) authorizeHLS(w http.ResponseWriter, r *http.Request, path string) (string, bool) {
	h := w.Header()
	h.Add("Vary", "Origin")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
	policy, err := s.playbackPolicy(r.Context())
	if err != nil {
		http.Error(w, "Playback settings unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if origin := r.Header.Get("Origin"); origin != "" {
		host := originHost(origin)
		if host == "" || (!strings.EqualFold(host, r.Host) && !slices.Contains(policy.Domains, host)) {
			http.Error(w, "Playback origin is not allowed", http.StatusForbidden)
			return "", false
		}
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Cross-Origin-Resource-Policy", "cross-origin")
		h.Set("Access-Control-Expose-Headers", "Accept-Ranges, Content-Range")
	} else if (site == "same-site" || site == "cross-site") && r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		http.Error(w, "Cross-origin playback requires CORS", http.StatusForbidden)
		return "", false
	}
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Range, Authorization")
		w.WriteHeader(http.StatusNoContent)
		return "", false
	}
	values := r.URL.Query()[liveproxy.PlaybackToken]
	if len(values) == 0 && (policy.Key == "" || s.mayWatch(r, path)) {
		return "", true
	}
	if len(values) != 1 || policy.Key == "" || !hmac.Equal([]byte(values[0]), []byte(policy.token(path))) {
		http.Error(w, "Playback key is missing or invalid", http.StatusForbidden)
		return "", false
	}
	return values[0], true
}

func (s *Server) hlsOptions(w http.ResponseWriter, r *http.Request) {
	s.authorizeHLS(w, r, "")
}
