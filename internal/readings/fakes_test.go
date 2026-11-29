package readings_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/fakes"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

// TestReaderAgainstFakeWorld runs the real queries through the real client
// against the fake Prometheus, which must give the Reader usable answers.
func TestReaderAgainstFakeWorld(t *testing.T) {
	_, p, _, _ := fakes.New().Handlers()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	r, err := readings.New(prom.New(srv.URL, httpx.New(5*time.Second, 16<<20)), "", time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := r.Read(context.Background())
	if len(got.Problems) != 0 {
		t.Fatalf("problems %v", got.Problems)
	}
	if v, ok := got.Host.CPU.Last(); !ok || v < 0 || v > 1 {
		t.Fatalf("cpu %v %v", v, ok)
	}
	if v, ok := got.Host.Mem.Last(); !ok || v < 0 || v > 1 {
		t.Fatalf("mem %v %v", v, ok)
	}
	if _, ok := got.Host.Load1.Last(); !ok || got.Host.MemTotal == nil {
		t.Fatal("load or mem total missing")
	}
	if len(got.Host.Pools) < 2 || len(got.Host.Disks) != 2 || got.Host.Disks[1].Passed {
		t.Fatalf("pools %v disks %v", got.Host.Pools, got.Host.Disks)
	}
	if c := got.Containers["shop-api"]; c.Restarts24h == nil || *c.Restarts24h != 2 {
		t.Fatalf("shop-api %+v", c)
	}
	if len(got.Containers) == 0 || len(got.Datasets) == 0 {
		t.Fatal("containers or datasets empty")
	}
	if h := got.Hosts["admin.example.com"]; h.ProbeUp == nil || *h.ProbeUp {
		t.Fatalf("admin probe %+v", h)
	}
	if h := got.Hosts["shop.example.com"]; h.ProbeUp == nil || !*h.ProbeUp {
		t.Fatalf("shop probe %+v", h)
	}
}

// TestChartsAgainstFakeWorld runs the chart queries through the real client
// against the fake Prometheus.
func TestChartsAgainstFakeWorld(t *testing.T) {
	_, p, _, _ := fakes.New().Handlers()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	r, err := readings.New(prom.New(srv.URL, httpx.New(5*time.Second, 16<<20)), "", time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w, err := readings.ParseWindow("", "", now)
	if err != nil {
		t.Fatal(err)
	}
	st := inventory.Stack{
		Name:       "shop",
		Containers: []inventory.Container{{Name: "shop-web"}, {Name: "shop-api"}, {Name: "shop-db"}},
		Routes:     []inventory.Route{{FQDN: "shop.example.com"}, {FQDN: "api.example.com"}},
	}
	cs, problems := r.StackCharts(context.Background(), st, w)
	if len(problems) != 0 || len(cs) != 6 {
		t.Fatalf("charts %d problems %v", len(cs), problems)
	}
	for _, c := range cs {
		if len(c.Series) == 0 || len(c.Series[0].Points) == 0 {
			t.Errorf("chart %s has no points: %+v", c.ID, c)
		}
		for _, s := range c.Series {
			if len(s.Points) > 241 {
				t.Errorf("chart %s series %s has %d points", c.ID, s.Name, len(s.Points))
			}
		}
	}
	for _, c := range cs {
		if c.ID == "status" && len(c.Series[2].Points) == 0 {
			t.Error("fake world has no 4xx points")
		}
	}
	cc, problems := r.ContainerCharts(context.Background(), inventory.Container{Name: "shop-web", MemLimit: 256 << 20}, w)
	if len(problems) != 0 || len(cc) != 4 {
		t.Fatalf("container charts %d problems %v", len(cc), problems)
	}
}
