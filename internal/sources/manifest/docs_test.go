package manifest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestDocsManifestExampleValid checks that the rendered example manifest in
// docs/ansible-integration.md passes the manifest loader.
func TestDocsManifestExampleValid(t *testing.T) {
	b, err := os.ReadFile("../../../docs/ansible-integration.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```json\n(.*?)\n```").FindSubmatch(b)
	if m == nil {
		t.Fatal("docs/ansible-integration.md has no fenced json example")
	}
	var head struct {
		Stack string `json:"stack"`
	}
	if err := json.Unmarshal(m[1], &head); err != nil || head.Stack == "" {
		t.Fatalf("example is not JSON with a stack field: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, head.Stack+".json"), m[1], 0o600); err != nil {
		t.Fatal(err)
	}
	got, probs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probs {
		t.Errorf("example manifest rejected: %s: %s", p.File, p.Reason)
	}
	if len(got) != 1 {
		t.Errorf("loaded %d manifests, want 1", len(got))
	}
}
