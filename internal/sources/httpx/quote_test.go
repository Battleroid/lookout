package httpx

import (
	"strconv"
	"testing"
)

func TestQuoteLabel(t *testing.T) {
	for _, s := range []string{"plain", "a\"b\\c", "line\nbreak", "a\"}|~\".*", "tab\tüñí", "\x00\r", "back`tick", "\xff"} {
		q := QuoteLabel(s)
		if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
			t.Fatalf("%q: not quoted: %s", s, q)
		}
		got, err := strconv.Unquote(q)
		if s == "\xff" {
			if err != nil || got != s {
				t.Fatalf("invalid utf-8 must stay a valid literal, got %s", q)
			}
			continue
		}
		if err != nil || got != s {
			t.Fatalf("%q: round trip gave %q, %v (literal %s)", s, got, err, q)
		}
	}
	if q := QuoteLabel("a\"}|~\".*"); q != `"a\"}|~\".*"` {
		t.Fatalf("got %s", q)
	}
}
