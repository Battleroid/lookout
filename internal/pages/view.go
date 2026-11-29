package pages

import "github.com/Battleroid/lookout/internal/inventory"

// Crumb is one step of a breadcrumb trail. The last has no Href.
type Crumb struct{ Label, Href string }

// stackView is the stack template's data: the page and its frame.
type stackView struct {
	StackPage
	Crumbs []Crumb
	Down   []inventory.SourceStatus
}

type containerView struct {
	Name   string
	Crumbs []Crumb
	Down   []inventory.SourceStatus
}

// stackCrumbs is the trail to a stack, or to one of its containers.
func stackCrumbs(stack, container string) []Crumb {
	if container == "" {
		return []Crumb{{"Stacks", "/"}, {stack, ""}}
	}
	return []Crumb{{"Stacks", "/"}, {stack, "/stacks/" + stack}, {container, ""}}
}

// downSources lists the sources a snapshot reports down, in order.
func downSources(snap inventory.Snapshot) []inventory.SourceStatus {
	var out []inventory.SourceStatus
	for _, st := range snap.Sources {
		if st.State == inventory.StateDown {
			out = append(out, st)
		}
	}
	return out
}
