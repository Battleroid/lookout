// Command lookout is a read-only observability UI for Docker Compose stacks:
// `serve` (the default) and `healthcheck` for the Docker HEALTHCHECK.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Battleroid/lookout/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Release the signal handler as soon as the first signal arrives, so a
	// second one kills the process while it is draining.
	go func() { <-ctx.Done(); stop() }()
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	stop()
	os.Exit(code)
}

const usage = `usage:
  lookout [serve]
  lookout healthcheck
  lookout version
  lookout check-sources [--dump] [--timeout 60s]
  lookout admin create-user --username U --email E [--admin] [--keep-password] --password-stdin
  lookout admin reset-password --username U [--keep-password] --password-stdin
  lookout admin reset-mfa --username U
  lookout admin set-role --username U --role admin|reader
  lookout admin list-users
`

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, getenv, stderr, nil)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintln(stdout, "lookout "+version.String())
		return 0
	case "admin":
		err = admin(ctx, args[1:], stdin, stdout, stderr, getenv)
	case "check-sources":
		err = checkSources(ctx, args[1:], stdout, stderr, getenv)
	case "healthcheck":
		err = healthcheck(getenv)
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "lookout: unknown command %q\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			_, _ = fmt.Fprintf(stderr, "lookout: %v\n%s", err, usage)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "lookout: %v\n", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }
