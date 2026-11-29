package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// loader reads LOOKOUT_* variables and collects every problem. Its messages
// name the variable and never echo a value.
type loader struct {
	getenv func(string) string
	errs   []error
}

func (l *loader) fail(format string, a ...any) { l.errs = append(l.errs, fmt.Errorf(format, a...)) }

func (l *loader) raw(name string) string { return strings.TrimSpace(l.getenv("LOOKOUT_" + name)) }

func (l *loader) str(name, def string) string {
	if v := l.raw(name); v != "" {
		return v
	}
	return def
}

// secret reads LOOKOUT_<name>, or the contents of the file named by
// LOOKOUT_<name>_FILE. Setting both is an error. ok is false when the
// variables were unusable, in which case the failure is already recorded.
func (l *loader) secret(name string) (v string, ok bool) {
	v = strings.TrimSpace(l.getenv("LOOKOUT_" + name))
	f := l.raw(name + "_FILE")
	switch {
	case v != "" && f != "":
		l.fail("set LOOKOUT_%s or LOOKOUT_%s_FILE, not both", name, name)
		return "", false
	case f != "":
		b, err := os.ReadFile(f) // #nosec G304 -- operator-supplied path
		if err != nil {
			l.fail("LOOKOUT_%s_FILE could not be read", name) // the OS error would echo the path
			return "", false
		}
		v = strings.TrimSpace(string(b))
		if v == "" {
			l.fail("LOOKOUT_%s_FILE is empty", name)
			return "", false
		}
		return v, true
	default:
		return v, true
	}
}

func (l *loader) integer(name string, def int) int {
	v := l.raw(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail("LOOKOUT_%s must be a whole number", name)
		return def
	}
	return n
}

// list splits a comma-separated variable, trimming blanks and keeping case.
func (l *loader) list(name string) []string {
	var out []string
	for _, f := range strings.Split(l.raw(name), ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// prefixes parses a list of CIDRs or bare addresses.
func (l *loader) prefixes(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range l.list(name) {
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				l.fail("LOOKOUT_%s has an entry that is not an address or CIDR", name)
				continue
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			l.fail("LOOKOUT_%s has an entry that is not an address or CIDR", name)
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}
