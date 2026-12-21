package openaev

import "regexp"

// implantPrefix is how the OpenAEV implant names the process it spawns for an
// inject: oaev-implant-<inject_id>-agent-<agent_id>. Collectors correlate on it
// (parent_process_name), and so does CyclOps.
const implantPrefix = "oaev-implant-"

var injectIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{7,63}$`)

// ImplantMarker returns the process-name prefix that identifies everything the
// implant ran for one inject (the atomic testing id): "oaev-implant-<id>-agent-".
// ok is false when id does not look like an OpenAEV id; the marker is later
// matched against SIEM text, so an arbitrary string is never accepted.
func ImplantMarker(injectID string) (marker string, ok bool) {
	if !injectIDRe.MatchString(injectID) {
		return "", false
	}
	return implantPrefix + injectID + "-agent-", true
}
