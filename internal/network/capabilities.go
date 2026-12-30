package network

import (
	"encoding/json"
	"slices"
	"strings"
)

// Peers without an offer speak the original 3.0 control protocol. A feature
// can only be enabled with a mutual offer on this authenticated connection.
const (
	MinimumProtocolVersion = 1
	ProtocolVersion        = 1
	endpointFeature        = "control-endpoint-v1"
	authorityFeature       = "roster-authority-v1"
	sharedFeature          = "roster-shared-v2"
)

type protocolOffer struct {
	Program  string `json:",omitempty"`
	Min, Max int
	Features []string
}

type agreement struct {
	state, program string
	version        int
	features       []string
}

func programLabel(s string) string {
	if len(s) > 64 || strings.IndexFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune("._-+", r))
	}) >= 0 {
		return ""
	}
	return s
}

func localOffer(program string) json.RawMessage {
	b, _ := json.Marshal(protocolOffer{
		Program: programLabel(program), Min: MinimumProtocolVersion, Max: ProtocolVersion,
		Features: []string{endpointFeature, authorityFeature, sharedFeature},
	})
	return b
}

func negotiate(raw json.RawMessage) agreement {
	if len(raw) == 0 {
		return agreement{state: "legacy", version: 1}
	}
	var offer protocolOffer
	if len(raw) > 4096 || json.Unmarshal(raw, &offer) != nil || offer.Min < 1 || offer.Min > offer.Max ||
		offer.Min > ProtocolVersion || offer.Max < MinimumProtocolVersion {
		return agreement{state: "incompatible"}
	}
	result := agreement{state: "negotiated", version: min(offer.Max, ProtocolVersion), program: programLabel(offer.Program)}
	if len(offer.Features) <= 64 {
		for _, feature := range []string{endpointFeature, authorityFeature, sharedFeature} {
			if slices.Contains(offer.Features, feature) {
				result.features = append(result.features, feature)
			}
		}
	}
	return result
}

func (a agreement) endpoints() bool {
	return a.state == "negotiated" && slices.Contains(a.features, endpointFeature)
}

func (a agreement) authority() bool {
	return a.state == "negotiated" && slices.Contains(a.features, authorityFeature)
}

// An owner-managed peer may understand delegated actions but still assume
// the root key is always an active member. Shared rosters require both.
func (a agreement) supportsGovernance(shared bool) bool {
	return a.authority() && (!shared || slices.Contains(a.features, sharedFeature))
}
