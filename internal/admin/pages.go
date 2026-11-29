package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/invites"
	"github.com/Battleroid/lookout/internal/web"
)

// userRow is one account as the users table shows it.
type userRow struct {
	accounts.User
	Factors accounts.Factors
	SSO     []string // linked identities' provider usernames
	HasSSO  bool
	Self    bool
}

// usersPage handles GET /admin/users.
func (s *Service) usersPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := s.d.Accounts.Store()
	us, err := st.ListUsers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	factors, err := st.AllFactors(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	me := auth.FromContext(ctx)
	rows := make([]userRow, 0, len(us))
	for _, u := range us {
		ids, err := st.Identities(ctx, u.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		row := userRow{User: u, Factors: factors[u.ID], Self: u.ID == me.UserID, HasSSO: len(ids) > 0}
		for _, id := range ids {
			name := id.Username
			if name == "" {
				name = "linked"
			}
			row.SSO = append(row.SSO, name)
		}
		rows = append(rows, row)
	}
	var invs []invites.Invite
	if s.d.Invites != nil {
		all, err := s.d.Invites.Store().List(ctx)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, in := range all {
			if in.Pending() {
				invs = append(invs, in)
			}
		}
	}
	mine, err := st.UserByID(ctx, me.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mineFactors, err := st.Factors(ctx, me.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.d.Render.Page(w, r, http.StatusOK, "admin/users", web.View{Title: "Users", Path: r.URL.Path, Data: map[string]any{
		"Users": rows, "Invites": invs, "MailEnabled": s.d.Mail.Enabled(), "MyEmail": mine.Email,
		"User": mine, "Factors": mineFactors, "Me": me.UserID,
	}})
}

const auditPageSize = 50

// auditRow is one audit entry.
type auditRow struct {
	ID     int64
	At     time.Time
	Actor  string
	IP     string
	Action string
	Target string
}

// auditPage handles GET /admin/audit?action=&before=: the log newest first,
// 50 at a time, keyset-paged by id.
func (s *Service) auditPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	action := r.URL.Query().Get("action")
	if len(action) > 64 {
		action = ""
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT a.id, a.at, coalesce(u.username, ''), coalesce(a.ip, ''), a.action, coalesce(a.target, '')
		FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id
		WHERE (?1 = '' OR a.action = ?1) AND (?2 <= 0 OR a.id < ?2)
		ORDER BY a.id DESC LIMIT ?3`, action, before, auditPageSize+1)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var out []auditRow
	for rows.Next() {
		var (
			a  auditRow
			at int64
		)
		if err := rows.Scan(&a.ID, &at, &a.Actor, &a.IP, &a.Action, &a.Target); err != nil {
			_ = rows.Close()
			s.serverError(w, r, err)
			return
		}
		a.At = db.Time(at)
		out = append(out, a)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	older := ""
	if len(out) > auditPageSize {
		out = out[:auditPageSize]
		q := url.Values{"before": {strconv.FormatInt(out[len(out)-1].ID, 10)}}
		if action != "" {
			q.Set("action", action)
		}
		older = "/admin/audit?" + q.Encode()
	}
	actions, err := s.actions(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.d.Render.Page(w, r, http.StatusOK, "admin/audit", web.View{Title: "Audit log", Path: r.URL.Path, Data: map[string]any{
		"Rows": out, "Action": action, "Actions": actions, "Older": older, "Paged": before > 0,
	}})
}

func (s *Service) actions(r *http.Request) ([]string, error) {
	rows, err := s.d.DB.R.QueryContext(r.Context(), `SELECT DISTINCT action FROM audit_log ORDER BY action`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
