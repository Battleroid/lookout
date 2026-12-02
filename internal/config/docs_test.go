package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// repoRoot is the repository root, relative to this package.
const repoRoot = "../.."

// readRepoFile reads a file given relative to the repository root.
func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// docFiles lists the repository's documentation files (relative to the root):
// docs/**/*.md except the vendored kit docs, plus README.md. With deploy, it
// also lists deploy/**/*.yml.
func docFiles(t *testing.T, deploy bool) []string {
	t.Helper()
	files := []string{"README.md"}
	walk := func(dir, ext string) {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "docs/dev/patchbay" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(rel, ext) {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	walk("docs", ".md")
	if deploy {
		walk("deploy", ".yml")
	}
	sort.Strings(files)
	return files
}

// loaderMethods are the loader methods whose first argument is a variable
// name with the LOOKOUT_ prefix left off.
var loaderMethods = map[string]bool{
	"raw": true, "str": true, "secret": true, "list": true,
	"integer": true, "prefixes": true, "sourceURL": true,
}

// configVars returns every LOOKOUT_* name the non-test files of this package
// read, including the _FILE variant of each secret.
func configVars(t *testing.T) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	vars := map[string]bool{}
	{
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				var fn string
				switch c := call.Fun.(type) {
				case *ast.Ident:
					fn = c.Name
				case *ast.SelectorExpr:
					fn = c.Sel.Name
				default:
					return true
				}
				if fn != "getenv" && !loaderMethods[fn] {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				name, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				if !strings.HasPrefix(name, "LOOKOUT_") {
					name = "LOOKOUT_" + name
				}
				vars[name] = true
				if fn == "secret" {
					vars[name+"_FILE"] = true
				}
				return true
			})
		}
	}
	return vars
}

var lookoutVarRe = regexp.MustCompile(`\bLOOKOUT_[A-Z0-9_]*`)

func TestDocsConfigVarsInSync(t *testing.T) {
	vars := configVars(t)
	for _, want := range []string{"LOOKOUT_LISTEN", "LOOKOUT_SMTP_HOST", "LOOKOUT_SECRET_KEY_FILE", "LOOKOUT_METRICS_TOKEN"} {
		if !vars[want] {
			t.Fatalf("config parser did not find %s (found %d names)", want, len(vars))
		}
	}

	// Names read outside this package; they may appear in docs, but they are
	// not configuration.
	known := map[string]bool{"LOOKOUT_FAKES_CROWD": true, "LOOKOUT_TEST_LOG": true}
	for v := range vars {
		known[v] = true
	}
	for _, rel := range docFiles(t, true) {
		for _, m := range lookoutVarRe.FindAllString(readRepoFile(t, rel), -1) {
			if strings.HasSuffix(m, "_") { // a glob such as LOOKOUT_SMTP_*
				continue
			}
			if !known[m] {
				t.Errorf("%s mentions %s, which the code does not read", rel, m)
			}
		}
	}

	cfg := readRepoFile(t, "docs/configuration.md")
	for v := range vars {
		if strings.HasSuffix(v, "_FILE") {
			continue
		}
		if !regexp.MustCompile(`\b` + v + `\b`).MatchString(cfg) {
			t.Errorf("docs/configuration.md does not document %s", v)
		}
	}
}

// mdLinkRe matches an inline Markdown link or image target: "](target)". A
// title after the target ("](x "t")") is cut off by brokenLinks.
var mdLinkRe = regexp.MustCompile(`\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)

// brokenLinks returns the relative links in md (a file at rel, relative to
// the repository root) whose target file or directory does not exist, and
// how many relative links it checked. Absolute URLs, mailto links and pure
// #anchors are skipped; a #fragment is stripped before the lookup.
func brokenLinks(rel, md string) (broken []string, checked int) {
	for _, m := range mdLinkRe.FindAllStringSubmatch(md, -1) {
		target := m[1]
		if strings.HasPrefix(target, "#") || strings.HasPrefix(target, "mailto:") ||
			strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			continue
		}
		if i := strings.IndexByte(target, '#'); i >= 0 {
			target = target[:i]
		}
		checked++
		path := filepath.Join(repoRoot, filepath.Dir(rel), filepath.FromSlash(target))
		if _, err := os.Stat(path); err != nil {
			broken = append(broken, target)
		}
	}
	return broken, checked
}

func TestDocsLinksResolve(t *testing.T) {
	// The checker itself must notice a broken link and accept a good one.
	got, n := brokenLinks("docs/x.md", "[a](deploy.md#steps) [b](nope.md) [c](https://example.com/nope) [d](#top) [e](../README.md)")
	if n != 3 || len(got) != 1 || got[0] != "nope.md" {
		t.Fatalf("brokenLinks = %v (checked %d), want only nope.md of 3 checked", got, n)
	}

	total := 0
	for _, rel := range docFiles(t, false) {
		broken, n := brokenLinks(rel, readRepoFile(t, rel))
		total += n
		for _, b := range broken {
			t.Errorf("%s links to %s, which does not exist", rel, b)
		}
	}
	if total < 20 {
		t.Fatalf("checked only %d relative links; the link pattern is probably wrong", total)
	}
}
