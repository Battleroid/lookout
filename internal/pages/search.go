package pages

import (
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/web"
)

// maxSearchItems caps the whole index; later sections are cut first.
const maxSearchItems = 2000

// searchItem is one command palette entry. It holds names only.
type searchItem struct {
	Label    string `json:"label"`
	Href     string `json:"href"`
	Keywords string `json:"keywords"`
	Hint     string `json:"hint"`
	Icon     string `json:"icon"`
}

type searchSection struct {
	Label string       `json:"label"`
	Items []searchItem `json:"items"`
}

type searchIndex struct {
	Sections []searchSection `json:"sections"`
}

// hostnameRE is a simple hostname: dot-separated labels, with a leading "*"
// label allowed for wildcard routes.
var hostnameRE = regexp.MustCompile(`^(\*|[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// validHostname reports whether fqdn is an ASCII, simple hostname.
func validHostname(fqdn string) bool {
	k, ok := readings.HostKey(fqdn)
	return ok && len(k) <= 253 && hostnameRE.MatchString(k)
}

func stackHref(stack string) string { return "/stacks/" + url.PathEscape(stack) }

// buildSearchIndex lists the pages and the names in snap. admin adds the admin
// pages. Items are sorted by label within a section, and sections run in a
// fixed order, so the same inputs give the same bytes.
func buildSearchIndex(snap inventory.Snapshot, admin bool) searchIndex {
	pagesSec := searchSection{Label: "Pages", Items: []searchItem{
		{Label: "Stacks", Href: "/", Keywords: "host overview home", Icon: "list"},
		{Label: "Alerts", Href: "/alerts", Keywords: "firing silences rules", Icon: "list"},
		{Label: "Changes", Href: "/changes", Keywords: "history events timeline", Icon: "list"},
		{Label: "Settings", Href: "/settings", Keywords: "account password passkeys", Icon: "list"},
	}}
	if admin {
		pagesSec.Items = append(pagesSec.Items,
			searchItem{Label: "Users", Href: "/admin/users", Keywords: "admin accounts", Icon: "list"},
			searchItem{Label: "Audit log", Href: "/admin/audit", Keywords: "admin events", Icon: "list"})
	}

	stacks := slices.Clone(snap.Stacks)
	slices.SortFunc(stacks, func(a, b inventory.Stack) int { return cmp.Compare(a.Name, b.Name) })

	var stackItems, containers, hosts []searchItem
	type ref struct {
		first  string
		stacks []string
	}
	images, networks, datasets := map[string]*ref{}, map[string]*ref{}, map[string]*ref{}
	note := func(m map[string]*ref, key, stack string) {
		if key == "" {
			return
		}
		r := m[key]
		if r == nil {
			r = &ref{first: stack}
			m[key] = r
		}
		if !slices.Contains(r.stacks, stack) {
			r.stacks = append(r.stacks, stack)
		}
	}
	for _, s := range stacks {
		if !inventory.ValidStackName(s.Name) {
			continue
		}
		stackItems = append(stackItems, searchItem{Label: s.Name, Href: stackHref(s.Name), Keywords: "stack", Hint: s.Health, Icon: "home"})
		for _, c := range s.Containers {
			if inventory.ValidContainerName(c.Name) {
				containers = append(containers, searchItem{Label: c.Name, Href: stackHref(s.Name) + "/c/" + url.PathEscape(c.Name), Keywords: s.Name + " " + c.Service, Hint: s.Name, Icon: "server"})
			}
			note(images, c.Image, s.Name)
		}
		seenHost := map[string]bool{}
		for _, r := range s.Routes {
			if !validHostname(r.FQDN) || seenHost[r.FQDN] {
				continue
			}
			seenHost[r.FQDN] = true
			hosts = append(hosts, searchItem{Label: r.FQDN, Href: stackHref(s.Name), Keywords: s.Name, Hint: r.Exposure, Icon: "link"})
		}
		for _, n := range s.Networks {
			note(networks, n.Name, s.Name)
		}
		for _, v := range s.Volumes {
			note(datasets, v.Dataset, s.Name)
		}
	}
	fromRefs := func(m map[string]*ref, anchor, icon string, hint bool) []searchItem {
		var out []searchItem
		for key, r := range m {
			it := searchItem{Label: key, Href: stackHref(r.first) + anchor, Keywords: strings.Join(r.stacks, " "), Icon: icon}
			if hint {
				it.Hint = strings.Join(r.stacks, ", ")
			} else {
				it.Hint = r.first
			}
			out = append(out, it)
		}
		return out
	}
	secs := []searchSection{
		pagesSec,
		{Label: "Stacks", Items: stackItems},
		{Label: "Containers", Items: containers},
		{Label: "Hostnames", Items: hosts},
		{Label: "Images", Items: fromRefs(images, "#panel-containers", "database", true)},
		{Label: "Networks", Items: fromRefs(networks, "#panel-networks", "network", false)},
		{Label: "Datasets", Items: fromRefs(datasets, "#panel-storage", "database", false)},
	}
	idx := searchIndex{Sections: []searchSection{}}
	left := maxSearchItems
	for _, sec := range secs {
		slices.SortFunc(sec.Items, func(a, b searchItem) int {
			return cmp.Or(cmp.Compare(a.Label, b.Label), cmp.Compare(a.Href, b.Href))
		})
		if len(sec.Items) > left {
			sec.Items = sec.Items[:left]
		}
		left -= len(sec.Items)
		if len(sec.Items) > 0 {
			idx.Sections = append(idx.Sections, sec)
		}
	}
	return idx
}

// search serves the command palette's index. It is built per request and
// never cached: the admin items depend on the caller.
func (p *Pages) search(w http.ResponseWriter, r *http.Request) {
	pr := auth.FromContext(r.Context())
	w.Header().Set("Cache-Control", "no-store")
	web.JSON(w, http.StatusOK, buildSearchIndex(p.d.Inv.Snapshot(), pr != nil && pr.IsAdmin()))
}
