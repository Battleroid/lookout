package app

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/metrics"
)

// observeSnapshot exports enabled sources only: a disabled one has no series,
// an ok one is 1 and a down one is 0. The _unmanaged pseudo-stack is not a stack.
func TestObserveSnapshotSources(t *testing.T) {
	m := metrics.New(metrics.BuildInfo{}, inventory.SourceNames(), nil)
	observeSnapshot(m, inventory.Snapshot{
		Stacks:    []inventory.Stack{{Name: "shop", Containers: make([]inventory.Container, 2)}, {Name: inventory.UnmanagedStack}},
		Unmanaged: make([]inventory.Container, 1),
		Sources: []inventory.SourceStatus{
			{Name: inventory.NameDocker, State: inventory.StateOK},
			{Name: inventory.NameAlertmanager, State: inventory.StateDown},
			{Name: inventory.NameCaddyfile, State: inventory.StateDisabled},
		},
	})
	rec := httptest.NewRecorder()
	m.Handler("").ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{`lookout_source_up{source="docker"} 1`, `lookout_source_up{source="alertmanager"} 0`, "lookout_inventory_stacks 1\n", "lookout_inventory_containers 3\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `source="caddyfile"`) {
		t.Error("a disabled source is exported")
	}
}
