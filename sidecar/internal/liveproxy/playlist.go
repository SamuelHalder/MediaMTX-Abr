package liveproxy

import (
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// PlaybackToken is the sidecar-only query parameter on a signed HLS link.
const PlaybackToken = "playback_key"

var playlistURI = regexp.MustCompile(`\bURI="([^"]+)"`)

// ReadPlaylist adds the token to relative HLS resource links and preserves MediaMTX's query parameters.
func ReadPlaylist(r io.Reader, token string) (string, error) {
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return "", err
	}
	if len(b) > limit {
		return "", errors.New("playlist too large")
	}
	addToken := func(ref string) string {
		u, err := url.Parse(ref)
		if err != nil || u.IsAbs() || u.Host != "" || u.Path == "" || u.Path == "." || u.Path == ".." ||
			strings.ContainsAny(u.Path, `/\`) || u.Fragment != "" {
			return ref
		}
		q := u.Query()
		q.Set(PlaybackToken, token)
		u.RawQuery = q.Encode()
		return u.String()
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			lines[i] = playlistURI.ReplaceAllStringFunc(line, func(attribute string) string {
				return `URI="` + addToken(attribute[5:len(attribute)-1]) + `"`
			})
		} else {
			lines[i] = addToken(trimmed)
		}
	}
	return strings.Join(lines, "\n"), nil
}
