package logs

import (
	"errors"
	"regexp"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Battleroid/lookout/internal/sources/loki"
)

// MaxFilterRunes is the longest line filter a Query may carry.
const MaxFilterRunes = 200

var (
	// ErrDisabled means Loki is not configured.
	ErrDisabled = errors.New("logs: disabled")
	// ErrBadLine means the line filter is too long, not valid UTF-8 or has a
	// control character.
	ErrBadLine = errors.New("logs: bad line filter")
	// ErrBadContainer means a container name is not a valid Docker name.
	ErrBadContainer = errors.New("logs: bad container name")
)

// containerRE is Docker's container name rule.
var containerRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)

// Query is one log query. Users never supply LogQL: every part is a typed
// value that LogQL quotes into a fixed template.
type Query struct {
	Stack      string
	Containers []string // validated against the stack by the caller
	Line       string   // optional |= filter
	From, To   time.Time
	Limit      int // clamped to 1..1000
}

// LogQL returns the exact query for q: the stream selector plus at most one
// quoted |= line filter. Besides the caller's check against the stack, each
// container must match Docker's name rule.
func (s *Service) LogQL(q Query) (string, error) {
	if s == nil {
		return "", ErrDisabled
	}
	return buildLogQL(q)
}

func buildLogQL(q Query) (string, error) {
	for _, c := range q.Containers {
		if !containerRE.MatchString(c) {
			return "", ErrBadContainer
		}
	}
	sel, err := loki.Selector(q.Stack, q.Containers)
	if err != nil {
		return "", err
	}
	if q.Line == "" {
		return sel, nil
	}
	if utf8.RuneCountInString(q.Line) > MaxFilterRunes || !utf8.ValidString(q.Line) {
		return "", ErrBadLine
	}
	for _, r := range q.Line {
		if unicode.IsControl(r) {
			return "", ErrBadLine
		}
	}
	return sel + " |= " + strconv.Quote(q.Line), nil
}
