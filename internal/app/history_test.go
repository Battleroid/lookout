package app_test

import (
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/testutil"
)

// The inventory feeds the history runner: the first build sets the baseline,
// and a later change in the world is recorded.
func TestHistoryWired(t *testing.T) {
	opt, w := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	d := s.App.DB()
	waitRows := func(what, query string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			var n int
			if err := d.R.QueryRow(query).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitRows("the baseline", `SELECT count(*) FROM stack_fingerprints WHERE stack = 'shop'`)
	var n int
	if err := d.R.QueryRow(`SELECT count(*) FROM changes`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("baseline wrote %d changes, %v", n, err)
	}
	w.AddStack("notes")
	waitRows("the new stack recorded", `SELECT count(*) FROM changes WHERE stack = 'notes' AND kind = 'stack_appeared'`)
}
