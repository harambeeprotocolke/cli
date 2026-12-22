package main

import (
	"net"
	"strings"
)

// lanPublishBaseURL is this process's LAN-pinned client base (empty unless
// --duckdns-ip / HB_DUCKDNS_IP pins the deployment to a LAN address). The
// stats handler reports it as the node's attribution URL so browsers can
// match registry records to the node they actually probed — while
// PublicURL() stays empty because a LAN pin is NOT an internet claim
// (SDD §17: only verified public legs may be published as public).
var lanPublishBaseURL string

// lanPublishBase computes the browser-facing base URL a LAN-pinned node
// publishes for itself: the operator's exact public URL first (only it
// carries the host-mapped port a container can never derive), else the
// --domain form with the listen port. Returns "" when the node is not
// LAN-pinned.
func lanPublishBase(lanPinned bool, publicURL, domain, listenAddr string) string {
	if !lanPinned {
		return ""
	}
	if u := strings.TrimRight(strings.TrimSpace(publicURL), "/"); u != "" {
		return u
	}
	if d := strings.TrimSpace(domain); d != "" {
		base := "https://" + d
		if _, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil && port != "" && port != "443" {
			base += ":" + port
		}
		return base
	}
	return ""
}
