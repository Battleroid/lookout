package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/app"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/config"
)

// admin runs the account recovery and bootstrap subcommands. They open the
// database the way serve does and audit as the CLI. Passwords come from stdin
// only (never argv, which other users can see in the process list).
func admin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return usageError{"admin needs a subcommand"}
	}
	switch args[0] {
	case "create-user":
		return adminCreateUser(ctx, args[1:], stdin, stdout, stderr, getenv)
	case "reset-password":
		return adminResetPassword(ctx, args[1:], stdin, stdout, stderr, getenv)
	case "reset-mfa":
		return adminResetMFA(ctx, args[1:], stdout, stderr, getenv)
	case "set-role":
		return adminSetRole(ctx, args[1:], stdout, stderr, getenv)
	case "list-users":
		return adminListUsers(ctx, args[1:], stdout, stderr, getenv)
	default:
		return usageError{fmt.Sprintf("unknown admin command %q", args[0])}
	}
}

// openStore opens the app's database and returns its account store.
func openStore(ctx context.Context, getenv func(string) string) (*accounts.Store, func(), error) {
	cfg, err := config.Load(getenv)
	if err != nil {
		return nil, nil, err
	}
	d, err := app.OpenDB(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, nil, err
	}
	return accounts.NewStore(d, nil), func() { _ = d.Close() }, nil
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// readPassword reads one line from stdin, drops the trailing newline and
// checks the password policy.
func readPassword(stdin io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(stdin, auth.MaxPasswordLen+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	password := strings.TrimRight(line, "\r\n")
	if err := auth.CheckPassword(password); err != nil {
		return "", err
	}
	return password, nil
}

func findUser(ctx context.Context, st *accounts.Store, name string) (accounts.User, error) {
	u, err := st.UserByUsername(ctx, strings.TrimSpace(name))
	if errors.Is(err, accounts.ErrNotFound) {
		return u, fmt.Errorf("no user %q", name)
	}
	return u, err
}

// create-user: the account must change the password at its first sign-in (it
// is a temporary one the admin hands over) unless --keep-password is given.
func adminCreateUser(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlags("create-user", stderr)
	username := fs.String("username", "", "username (1-32 letters, digits, '.', '_', '-')")
	email := fs.String("email", "", "email address")
	isAdmin := fs.Bool("admin", false, "make the user an admin (default: reader)")
	pwStdin := fs.Bool("password-stdin", false, "read the password from stdin")
	keep := fs.Bool("keep-password", false, "don't make the user change the password at the first sign-in")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *username == "" || *email == "" || !*pwStdin || fs.NArg() > 0 {
		return usageError{"create-user needs --username, --email and --password-stdin"}
	}
	password, err := readPassword(stdin)
	if err != nil {
		return err
	}
	st, closeDB, err := openStore(ctx, getenv)
	if err != nil {
		return err
	}
	defer closeDB()
	role := auth.RoleReader
	if *isAdmin {
		role = auth.RoleAdmin
	}
	u, err := st.CreateUser(ctx, accounts.NewUser{
		Username: *username, Email: *email, EmailVerified: true, Password: password, Role: role,
		MustChangePassword: !*keep,
	}, accounts.CLIActor())
	if err != nil {
		return err
	}
	// /setup is closed once an account exists, so a pending token is dead.
	if cfg, err := config.Load(getenv); err == nil {
		if err := accounts.RemoveSetupTokenIfUsers(ctx, st, cfg.DataDir); err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: could not remove the setup token: %v\n", err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "created %s %s (%s)\n", u.Role, u.Username, u.ID)
	return nil
}

// reset-password: the recovery path for a forgotten or compromised password.
// It sets the new password, which the user must change at the next sign-in
// unless --keep-password is given, and ends every session of the account.
func adminResetPassword(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlags("reset-password", stderr)
	username := fs.String("username", "", "the account's username")
	pwStdin := fs.Bool("password-stdin", false, "read the new password from stdin")
	keep := fs.Bool("keep-password", false, "don't make the user change the password at the next sign-in")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *username == "" || !*pwStdin || fs.NArg() > 0 {
		return usageError{"reset-password needs --username and --password-stdin"}
	}
	password, err := readPassword(stdin)
	if err != nil {
		return err
	}
	st, closeDB, err := openStore(ctx, getenv)
	if err != nil {
		return err
	}
	defer closeDB()
	u, err := findUser(ctx, st, *username)
	if err != nil {
		return err
	}
	if err := st.ResetPassword(ctx, u.ID, password, !*keep, accounts.CLIActor()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "reset the password of %s (%s); its sessions are ended\n", u.Username, u.ID)
	return nil
}

// reset-mfa: the recovery path for someone who lost their second factors. It
// removes their passkeys, authenticator app and recovery codes and ends every
// session. Shell access to the server is the proof.
func adminResetMFA(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlags("reset-mfa", stderr)
	username := fs.String("username", "", "the account's username")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *username == "" || fs.NArg() > 0 {
		return usageError{"reset-mfa needs --username"}
	}
	st, closeDB, err := openStore(ctx, getenv)
	if err != nil {
		return err
	}
	defer closeDB()
	u, err := findUser(ctx, st, *username)
	if err != nil {
		return err
	}
	if err := st.ResetMFA(ctx, u.ID, accounts.CLIActor()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "reset two-factor authentication of %s (%s); its sessions are ended\n", u.Username, u.ID)
	return nil
}

// set-role: changes a role. The last active admin can't be demoted.
func adminSetRole(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlags("set-role", stderr)
	username := fs.String("username", "", "the account's username")
	role := fs.String("role", "", "admin or reader")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *username == "" || (*role != auth.RoleAdmin && *role != auth.RoleReader) || fs.NArg() > 0 {
		return usageError{"set-role needs --username and --role admin|reader"}
	}
	st, closeDB, err := openStore(ctx, getenv)
	if err != nil {
		return err
	}
	defer closeDB()
	u, err := findUser(ctx, st, *username)
	if err != nil {
		return err
	}
	if err := st.SetRole(ctx, u.ID, *role, accounts.CLIActor()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s is now %s\n", u.Username, *role)
	return nil
}

// list-users prints one line per account: never a password hash.
func adminListUsers(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := newFlags("list-users", stderr)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() > 0 {
		return usageError{"list-users takes no arguments"}
	}
	st, closeDB, err := openStore(ctx, getenv)
	if err != nil {
		return err
	}
	defer closeDB()
	users, err := st.ListUsers(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "USERNAME\tROLE\tSTATUS\tEMAIL\tLAST SIGN-IN")
	for _, u := range users {
		last := "never"
		if u.LastLoginAt != nil {
			last = u.LastLoginAt.Format("2006-01-02 15:04 MST")
		}
		email := u.Email
		if email == "" {
			email = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Username, u.Role, u.Status, email, last)
	}
	return tw.Flush()
}
