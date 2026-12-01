// Package history reduces inventory stacks to fingerprints and turns two
// fingerprints into change events. Both functions are pure; storage lives
// elsewhere.
package history

import (
	"slices"

	"github.com/Battleroid/lookout/internal/inventory"
)

// ContainerFP is the part of a container that change history tracks. It holds
// no env, labels or command lines.
type ContainerFP struct {
	ID           string `json:"id"`
	Image        string `json:"image"`
	ImageID      string `json:"image_id"`
	State        string `json:"state"`
	Health       string `json:"health"`
	RestartCount int    `json:"restart_count"`
	OOMKilled    bool   `json:"oom_killed"`
	// LastOOMAt is the container's newest oom event, unix ms; 0 for none.
	LastOOMAt int64 `json:"last_oom_at,omitempty"`
}

// StackFP is the part of a stack that change history tracks. RoutesKnown and
// VolumesKnown say whether those lists came from a working source; Diff
// compares a list only when both sides know it.
type StackFP struct {
	Health       string                 `json:"health"`
	Containers   map[string]ContainerFP `json:"containers"` // by container name
	Routes       []string               `json:"routes"`     // sorted "fqdn path" keys
	RoutesKnown  bool                   `json:"routes_known"`
	Volumes      []string               `json:"volumes"` // sorted manifest volume names
	VolumesKnown bool                   `json:"volumes_known"`
}

// Fingerprint reduces st to its tracked fields. Lists are never nil, so the
// JSON form is stable. Routes and volumes are marked known; the Store clears
// that when their source is down.
func Fingerprint(st inventory.Stack) StackFP {
	fp := StackFP{
		Health:      st.Health,
		Containers:  make(map[string]ContainerFP, len(st.Containers)),
		Routes:      make([]string, 0, len(st.Routes)),
		Volumes:     make([]string, 0, len(st.Volumes)),
		RoutesKnown: true, VolumesKnown: true,
	}
	for _, c := range st.Containers {
		cf := ContainerFP{
			ID: c.ID, Image: c.Image, ImageID: c.ImageID, State: c.State,
			Health: c.Health, RestartCount: c.RestartCount, OOMKilled: c.OOMKilled,
		}
		if !c.LastOOMAt.IsZero() {
			cf.LastOOMAt = c.LastOOMAt.UnixMilli()
		}
		fp.Containers[c.Name] = cf
	}
	for _, r := range st.Routes {
		fp.Routes = append(fp.Routes, r.FQDN+" "+r.Path)
	}
	for _, v := range st.Volumes {
		fp.Volumes = append(fp.Volumes, v.Name)
	}
	slices.Sort(fp.Routes)
	fp.Routes = slices.Compact(fp.Routes)
	slices.Sort(fp.Volumes)
	fp.Volumes = slices.Compact(fp.Volumes)
	return fp
}
