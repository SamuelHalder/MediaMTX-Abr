package liveproxy

import (
	"strings"
	"testing"
)

func TestSignedPlaylist(t *testing.T) {
	in := "#EXTM3U\n#EXT-X-MEDIA:URI=\"audio.m3u8\"\n#EXT-X-PART:URI=\"part.mp4?session=id\"\nsegment.mp4\nhttps://other.example/remote.m3u8\n//other.example/remote.m3u8\n"
	want := "#EXTM3U\n#EXT-X-MEDIA:URI=\"audio.m3u8?playback_key=abc\"\n#EXT-X-PART:URI=\"part.mp4?playback_key=abc&session=id\"\nsegment.mp4?playback_key=abc\nhttps://other.example/remote.m3u8\n//other.example/remote.m3u8\n"
	got, err := ReadPlaylist(strings.NewReader(in), "abc")
	if err != nil || got != want {
		t.Fatalf("playlist: %v\n%s", err, got)
	}
}
