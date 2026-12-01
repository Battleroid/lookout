package history

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Kind is the type of a change event.
type Kind string

// Change kinds.
const (
	StackAppeared      Kind = "stack_appeared"
	StackDisappeared   Kind = "stack_disappeared"
	ContainerCreated   Kind = "container_created"
	ContainerRemoved   Kind = "container_removed"
	ContainerRecreated Kind = "container_recreated"
	ImageChanged       Kind = "image_changed"  // tag or digest (Image ref or ImageID)
	Restarted          Kind = "restarted"      // RestartCount increased; Detail "N restarts"
	HealthChanged      Kind = "health_changed" // container health or stack health; Detail "old → new"
	OOMKilled          Kind = "oom_killed"     // a newer oom event, or the flag false → true
	RouteAdded         Kind = "route_added"
	RouteRemoved       Kind = "route_removed"
	VolumeAdded        Kind = "volume_added"
	VolumeRemoved      Kind = "volume_removed"
	Suppressed         Kind = "suppressed" // written by the Store, never by Diff
)

// Event is one change. Detail is fixed-format text built from fingerprint
// fields only.
type Event struct {
	Stack   string
	Kind    Kind
	Subject string // container name, route key or volume name; "" for stack-level
	Detail  string
}

// Diff lists what changed from old to cur, in a fixed order: stack-level
// events, then container events by name and Kind, then routes, then volumes.
// A nil old means the stack appeared; a nil cur means it disappeared.
func Diff(stack string, old, cur *StackFP) []Event {
	switch {
	case old == nil && cur == nil:
		return nil
	case old == nil:
		return []Event{{Stack: stack, Kind: StackAppeared}}
	case cur == nil:
		return []Event{{Stack: stack, Kind: StackDisappeared}}
	}
	var out []Event
	add := func(k Kind, subject, detail string) {
		out = append(out, Event{Stack: stack, Kind: k, Subject: subject, Detail: detail})
	}
	if old.Health != cur.Health {
		add(HealthChanged, "", transition(old.Health, cur.Health))
	}

	names := make([]string, 0, len(old.Containers)+len(cur.Containers))
	for n := range old.Containers {
		names = append(names, n)
	}
	for n := range cur.Containers {
		if _, ok := old.Containers[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		o, inOld := old.Containers[n]
		c, inCur := cur.Containers[n]
		switch {
		case !inOld:
			add(ContainerCreated, n, "")
			continue
		case !inCur:
			add(ContainerRemoved, n, "")
			continue
		case o.ID != c.ID:
			// A new ID is a new container: its restart count, health and OOM
			// flag start over and say nothing. A daemon changes a container's
			// image only by recreating it, so the image is still compared.
			add(ContainerRecreated, n, "")
			if d, ok := imageChange(o, c); ok {
				add(ImageChanged, n, d)
			}
			continue
		}
		var evs []Event
		ev := func(k Kind, detail string) {
			evs = append(evs, Event{Stack: stack, Kind: k, Subject: n, Detail: detail})
		}
		if d, ok := imageChange(o, c); ok {
			ev(ImageChanged, d)
		}
		if c.RestartCount > o.RestartCount {
			ev(Restarted, fmt.Sprintf("%d restarts", c.RestartCount))
		}
		if ov, cv := healthView(o), healthView(c); ov != cv {
			ev(HealthChanged, transition(ov, cv))
		}
		// A newer oom event is a kill. The inspect flag turning on with no
		// newer event catches an event the stream missed, or one from while
		// Lookout was down (oom times live in memory, so the first build
		// after a restart has none); a kill with both is one event.
		if c.LastOOMAt > o.LastOOMAt || (!o.OOMKilled && c.OOMKilled && c.LastOOMAt <= o.LastOOMAt) {
			ev(OOMKilled, "")
		}
		slices.SortStableFunc(evs, func(a, b Event) int { return cmp.Compare(a.Kind, b.Kind) })
		out = append(out, evs...)
	}

	// A list one side doesn't know (its source was down) is not compared.
	if old.RoutesKnown && cur.RoutesKnown {
		for _, k := range setDiff(cur.Routes, old.Routes) {
			add(RouteAdded, k, "")
		}
		for _, k := range setDiff(old.Routes, cur.Routes) {
			add(RouteRemoved, k, "")
		}
	}
	if old.VolumesKnown && cur.VolumesKnown {
		for _, k := range setDiff(cur.Volumes, old.Volumes) {
			add(VolumeAdded, k, "")
		}
		for _, k := range setDiff(old.Volumes, cur.Volumes) {
			add(VolumeRemoved, k, "")
		}
	}
	return out
}

// imageChange is an ImageChanged event's Detail when the image ref, or else
// the image ID, differs.
func imageChange(o, c ContainerFP) (string, bool) {
	switch {
	case o.Image != c.Image:
		return o.Image + " → " + c.Image, true
	case o.ImageID != c.ImageID:
		return shortID(o.ImageID) + " → " + shortID(c.ImageID), true
	}
	return "", false
}

// healthView is the container's health while it is running and has one;
// otherwise its state, so a stopped or restarting container never shows a
// stale health status.
func healthView(c ContainerFP) string {
	if c.State == "running" && c.Health != "" {
		return c.Health
	}
	return c.State
}

func transition(from, to string) string {
	return orNone(from) + " → " + orNone(to)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// shortID is the first 12 hex digits of an image ID, without any "sha256:".
func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

// setDiff returns the sorted members of a that are not in b.
func setDiff(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Kinds lists every Kind, in a fixed order.
func Kinds() []Kind {
	return []Kind{StackAppeared, StackDisappeared, ContainerCreated, ContainerRemoved, ContainerRecreated,
		ImageChanged, Restarted, HealthChanged, OOMKilled, RouteAdded, RouteRemoved, VolumeAdded, VolumeRemoved, Suppressed}
}
