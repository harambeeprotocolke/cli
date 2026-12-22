package main

import "testing"

func TestLanPublishBase(t *testing.T) {
	cases := []struct {
		name      string
		pinned    bool
		publicURL string
		domain    string
		addr      string
		want      string
	}{
		{"not pinned", false, "https://x.example:1", "x.example", ":8080", ""},
		{"exact public url wins and is trimmed", true, "https://harambeenode.duckdns.org:18081/", "", "", "https://harambeenode.duckdns.org:18081"},
		{"domain fallback carries listen port", true, "", "harambeenet.duckdns.org", "0.0.0.0:18080", "https://harambeenet.duckdns.org:18080"},
		{"domain fallback omits 443", true, "", "harambeenet.duckdns.org", "0.0.0.0:443", "https://harambeenet.duckdns.org"},
		{"nothing to publish", true, "", "", "0.0.0.0:8080", ""},
	}
	for _, c := range cases {
		if got := lanPublishBase(c.pinned, c.publicURL, c.domain, c.addr); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
