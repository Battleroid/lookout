package inventory

import (
	"strings"
	"testing"
)

// The inventory's only template takes no label values: dataset suffixes are
// filtered client-side, so a stack name (hostile or not) never enters PromQL.
// The prefix is spliced into a metric name, so it is validated, not quoted.
func TestQueryTemplates(t *testing.T) {
	for prefix, want := range map[string]string{
		"":      "zfs_dataset_used_bytes",
		"acme_": "acme_zfs_dataset_used_bytes",
		"a:b_":  "a:b_zfs_dataset_used_bytes",
	} {
		got, err := datasetUsedQuery(prefix)
		if err != nil || got != want {
			t.Errorf("datasetUsedQuery(%q) = %q, %v; want %q", prefix, got, err, want)
		}
		if strings.ContainsAny(got, `{}"=~ `) {
			t.Errorf("query %q has matchers or operators", got)
		}
	}
	for _, hostile := range []string{
		`a"}|~".*`, `x{a="b"}`, `x or vector(1) `, "a\n", `9a`, `a-b`, `a}`, `"`,
	} {
		if q, err := datasetUsedQuery(hostile); err == nil {
			t.Errorf("hostile prefix %q accepted: %q", hostile, q)
		}
	}
}

func TestBadPrefixDisablesDatasetQuery(t *testing.T) {
	r := newRig(t)
	pp := &prefixProm{PromSource: r.pc, prefix: ""}
	d := r.deps()
	d.Prom, d.ZFSPrefix = pp, `x{a="b"} or vector(1)`
	s := built(t, d)
	if len(pp.queries) != 0 {
		t.Fatalf("queries sent with a bad prefix: %q", pp.queries)
	}
	if st := sourceOf(s, NamePrometheus); st.State != StateOK {
		t.Fatalf("prometheus %+v", st) // targets still load
	}
	if !strings.Contains(r.logs.String(), "ZFS metrics prefix is invalid") || strings.Contains(r.logs.String(), "vector(1)") {
		t.Fatalf("logs %s", r.logs.String())
	}
}
