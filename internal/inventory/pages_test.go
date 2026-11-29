package inventory

import (
	"slices"
	"strings"
	"testing"
)

func TestValidStackName(t *testing.T) {
	for name, want := range map[string]bool{
		"shop": true, "my.app_2": true, "a-b": true, "0x": true, strings.Repeat("a", 255): true,
		"": false, UnmanagedStack: false, "UPPER": false, "../x": false, "%2e%2e": false,
		"-x": false, ".x": false, "a b": false, strings.Repeat("a", 256): false,
	} {
		if got := ValidStackName(name); got != want {
			t.Errorf("ValidStackName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestContainerLabelsKept(t *testing.T) {
	s := built(t, newRig(t).deps())
	var api Container
	for _, c := range stackOf(t, s, "shop").Containers {
		if c.Name == "shop-api" {
			api = c
		}
	}
	if api.Labels["com.docker.compose.service"] != "api" || api.Labels["org.opencontainers.image.version"] != "1.4.0" {
		t.Fatalf("kept labels lost: %v", api.Labels)
	}
	if _, ok := api.Labels["x.basicauth.users"]; ok {
		t.Fatalf("hidden label key listed: %v", api.Labels)
	}
	for k, v := range api.Labels {
		if v == "[hidden]" || strings.Contains(v, "fakehash") {
			t.Errorf("label %s = %q", k, v)
		}
	}
}

func TestExitCodeAndSubnets(t *testing.T) {
	s := built(t, newRig(t).deps())
	shop := stackOf(t, s, "shop")
	var found bool
	for _, c := range shop.Containers {
		if c.Name == "shop-migrate" {
			found = true
			if c.State != "exited" || c.ExitCode != 0 {
				t.Errorf("shop-migrate %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("no shop-migrate")
	}
	for _, n := range shop.Networks {
		if len(n.Subnets) != 1 || !strings.HasPrefix(n.Subnets[0], "172.20.") {
			t.Errorf("network %s subnets %v", n.Name, n.Subnets)
		}
	}
}

func TestNetworkMembersCrossStack(t *testing.T) {
	s := built(t, newRig(t).deps())
	mon, ok := s.unmanagedNetworkNamed("monitoring")
	if !ok || len(mon.Members) != 2 || mon.Members[0].Stack != "" || mon.Members[0].Container != "metrics-ui" || mon.Members[1].Container != "edge-proxy" {
		t.Fatalf("monitoring members %+v", mon.Members)
	}
	var proxy NetworkRef
	for _, n := range stackOf(t, s, "shop").Networks {
		if n.Name == "proxy" {
			proxy = n
		}
	}
	var got []string
	for _, m := range proxy.Members {
		got = append(got, m.Stack+"/"+m.Container)
		if m.IP == "" {
			t.Errorf("member %+v has no IP", m)
		}
	}
	if want := []string{"edge/edge-proxy", "shop/shop-api", "shop/shop-web", "wiki/wiki-app"}; !slices.Equal(got, want) {
		t.Fatalf("proxy members %v, want %v", got, want)
	}
}

// unmanagedNetworkNamed is a test helper over the pseudo-stack.
func (s Snapshot) unmanagedNetworkNamed(name string) (NetworkRef, bool) {
	st, _ := s.Stack(UnmanagedStack)
	for _, n := range st.Networks {
		if n.Name == name {
			return n, true
		}
	}
	return NetworkRef{}, false
}

func TestHealthExitedZeroNotDegraded(t *testing.T) {
	run := Container{State: "running"}
	for code, want := range map[int]string{0: HealthOK, 1: HealthDegraded} {
		st := Stack{Containers: []Container{run, {State: "exited", ExitCode: code}}}
		if got := health(&st); got != want {
			t.Errorf("exited(%d): %s, want %s", code, got, want)
		}
	}
}

func TestSnapshotStackUnmanaged(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	i.refresh(t.Context())
	snap := i.Snapshot()
	st, ok := snap.Stack(UnmanagedStack)
	if !ok || st.Name != UnmanagedStack || st.Source != SourceDocker || st.Health != HealthOK ||
		len(st.Containers) != 1 || st.Containers[0].Name != "metrics-ui" || len(st.Networks) != 1 || st.Networks[0].Name != "monitoring" {
		t.Fatalf("unmanaged %+v ok=%v", st, ok)
	}
	if st.Services == nil || st.Mounts == nil || st.Routes == nil {
		t.Fatalf("nil slices would marshal null: %+v", st)
	}
	st.Containers[0].Name = "x"
	st.Containers[0].Labels["x"] = "y"
	st.Networks[0].Members[0].Container = "x"
	st.Networks[0].Subnets[0] = "x"
	again, _ := i.Snapshot().Stack(UnmanagedStack)
	if again.Containers[0].Name != "metrics-ui" || again.Containers[0].Labels["x"] != "" ||
		again.Networks[0].Members[0].Container == "x" || again.Networks[0].Subnets[0] == "x" {
		t.Fatal("mutating the returned stack changed the inventory")
	}
	if _, ok := i.Snapshot().Stack("shop"); !ok {
		t.Error("ordinary stack lost")
	}
	if _, ok := i.Snapshot().Stack("nope"); ok {
		t.Error("unknown stack found")
	}
	if _, ok := (Snapshot{}).Stack(UnmanagedStack); ok {
		t.Error("empty unmanaged should be false")
	}
}
