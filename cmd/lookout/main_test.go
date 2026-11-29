package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func runCmd(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(context.Background(), args, strings.NewReader(""), &out, &errb, func(string) string { return "" })
	return code, out.String(), errb.String()
}

func TestRunVersion(t *testing.T) {
	code, out, _ := runCmd("version")
	if code != 0 || out != "lookout dev (unknown)\n" {
		t.Fatalf("code=%d stdout=%q", code, out)
	}
}

func TestRunHelp(t *testing.T) {
	code, out, _ := runCmd("help")
	if code != 0 || !strings.Contains(out, "lookout healthcheck") {
		t.Fatalf("code=%d stdout=%q", code, out)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	code, _, errs := runCmd("bogus")
	if code != 2 || !strings.HasPrefix(errs, `lookout: unknown command "bogus"`) {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}
