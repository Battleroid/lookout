package topology

import (
	"os"
	"strings"
	"testing"
)

// Every icon the maps can produce must be one the vendored kit defines.
func TestIconsExistInKit(t *testing.T) {
	css, err := os.ReadFile("../web/static/vendor/patchbay/patchbay.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range Icons() {
		if !strings.Contains(string(css), ".pb-icon--"+i) {
			t.Errorf("icon %q is not in patchbay.css", i)
		}
	}
}

func TestIconFor(t *testing.T) {
	for _, tc := range []struct {
		k    Kind
		name string
		want string
	}{
		{KindInternet, "x", "cloud"}, {KindLAN, "x", "home"}, {KindRouter, "x", "network"},
		{KindProxy, "x", "lock"}, {KindRoute, "x", "link"}, {KindContainer, "x", "server"},
		{KindPath, "x", "folder"}, {KindVolume, "x", "database"}, {KindDataset, "x", "database"},
		{KindPool, "x", "database"}, {KindSnapshots, "x", "refresh"},
		{KindPipeline, "Docker", "server"}, {KindPipeline, "Vector", "activity"}, {KindPipeline, "Loki", "file"},
		{KindPipeline, "Grafana", "chart"}, {KindPipeline, "Rules", "shield"},
		{KindPipeline, "Alertmanager", "bell"}, {KindPipeline, "Notify", "inbox"},
		{KindPipeline, "Other", "server"}, {Kind("zzz"), "x", "server"},
	} {
		if got := iconFor(tc.k, tc.name); got != tc.want {
			t.Errorf("iconFor(%s, %s) = %s, want %s", tc.k, tc.name, got, tc.want)
		}
	}
}

func TestLegend(t *testing.T) {
	g := Graph{}
	g.Edges = []Edge{{State: EdgeActive}, {State: EdgeNormal}}
	if len(g.Legend()) != 0 {
		t.Errorf("one non-empty state: legend %v", g.Legend())
	}
	g.Edges = append(g.Edges, Edge{State: EdgeAsync}, Edge{State: EdgeDown})
	l := g.Legend()
	if len(l) != 3 || l[0].Text != "request path" || l[1].Text != "scheduled" || l[2].Text != "failing" {
		t.Errorf("legend = %v", l)
	}
}
