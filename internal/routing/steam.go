// Default lists adapted from Norain v0.2.6, see licenses/norain-0.2.6.txt.
package routing

import "strings"

// SteamAction matches a DNS label boundary, with the community CDN exception first.
func SteamAction(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, group := range []struct {
		names  []string
		action string
	}{{steamProxy, "proxy"}, {steamDirect, "direct"}} {
		for _, suffix := range group.names {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return group.action
			}
		}
	}
	return ""
}

var steamDirect = []string{
	"steampowered.com",
	"steamstatic.com",
	"steamcontent.com",
	"steamgames.com",
	"steamserver.net",
	"valvesoftware.com",
	"valve.net",
	"steamdeck.com",
	"steamchina.com",
	"s.team",
	"steamcdn-a.akamaihd.net",
	"steamstatic-a.akamaihd.net",
	"steamstore-a.akamaihd.net",
	"steamvideo-a.akamaihd.net",
	"steampipe.akamaized.net",
}

var steamProxy = []string{
	"steamcommunity.com",
	"steamcommunity-a.akamaihd.net",
	"steamusercontent.com",
	"steamusercontent-a.akamaihd.net",
	"community.akamai.steamstatic.com",
	"steam-chat.com",
	"steam.tv",
}
