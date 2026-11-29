package app

import (
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/web"
)

// stackNameRE bounds a requested name. Compose sets no length limit on
// project names; 255 is a sanity cap.
var stackNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,254}$`)

type stackSummary struct {
	Name       string   `json:"name"`
	Health     string   `json:"health"`
	Running    int      `json:"running"`
	Containers int      `json:"containers"`
	Exposures  []string `json:"exposures"`
	Source     string   `json:"source"`
	Routes     int      `json:"routes"`
}

type stacksResponse struct {
	Loading bool           `json:"loading"`
	BuiltAt *time.Time     `json:"built_at,omitempty"`
	Stacks  []stackSummary `json:"stacks"`
}

type unmatchedCounts struct {
	Targets        int `json:"targets"`
	Routes         int `json:"routes"`
	RouteConflicts int `json:"route_conflicts"`
}

type sourcesResponse struct {
	Loading          bool                        `json:"loading"`
	Sources          []inventory.SourceStatus    `json:"sources"`
	Unmatched        unmatchedCounts             `json:"unmatched"`
	ManifestProblems []inventory.ManifestProblem `json:"manifest_problems"`
	Caddyfile        inventory.CaddyfileStats    `json:"caddyfile"`
}

func summarize(s inventory.Stack) stackSummary {
	sum := stackSummary{Name: s.Name, Health: s.Health, Containers: len(s.Containers), Exposures: []string{}, Source: s.Source, Routes: len(s.Routes)}
	for _, c := range s.Containers {
		if c.State == "running" {
			sum.Running++
		}
	}
	for _, r := range s.Routes {
		if r.Exposure != "" && !slices.Contains(sum.Exposures, r.Exposure) {
			sum.Exposures = append(sum.Exposures, r.Exposure)
		}
	}
	slices.Sort(sum.Exposures)
	return sum
}

// registerInventoryAPI adds the read-only stack and source routes.
func registerInventoryAPI(rt *web.Router, inv *inventory.Inventory) {
	rt.Handle(web.Route{Pattern: "GET /api/stacks", Access: web.AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		snap := inv.Snapshot()
		out := stacksResponse{Loading: snap.BuiltAt.IsZero(), Stacks: []stackSummary{}}
		if !out.Loading {
			out.BuiltAt = &snap.BuiltAt
		}
		for _, s := range snap.Stacks {
			out.Stacks = append(out.Stacks, summarize(s))
		}
		web.JSON(w, http.StatusOK, out)
	})})
	rt.Handle(web.Route{Pattern: "GET /api/stacks/{name}", Access: web.AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if stackNameRE.MatchString(name) {
			for _, s := range inv.Snapshot().Stacks {
				if s.Name == name {
					web.JSON(w, http.StatusOK, s)
					return
				}
			}
		}
		web.APIError(w, http.StatusNotFound, "not_found", "No such stack.")
	})})
	rt.Handle(web.Route{Pattern: "GET /api/sources", Access: web.AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		snap := inv.Snapshot()
		out := sourcesResponse{
			Loading: snap.BuiltAt.IsZero(),
			Sources: snap.Sources,
			Unmatched: unmatchedCounts{
				Targets:        len(snap.Unmatched.Targets),
				Routes:         len(snap.Unmatched.Routes),
				RouteConflicts: len(snap.Unmatched.RouteConflicts),
			},
			ManifestProblems: snap.ManifestProblems,
			Caddyfile:        snap.Caddyfile,
		}
		if out.ManifestProblems == nil {
			out.ManifestProblems = []inventory.ManifestProblem{} // before the first build
		}
		web.JSON(w, http.StatusOK, out)
	})})
}
