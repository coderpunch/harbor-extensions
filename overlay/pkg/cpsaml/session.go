// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"time"

	"github.com/beego/beego/v2/server/web"
	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/user"
	"github.com/goharbor/harbor/src/pkg/usergroup"
)

// SessionKey deliberately differs from Harbor's "user" session key. An old
// Core binary, or one without this provider, cannot use these sessions.
const SessionKey = "cp-saml-v1"

type grant struct {
	UserID  int
	Groups  []int
	Nonce   string
	Policy  string
	Expires int64
}

func (p *provider) resolve(ctx context.Context, g grant) (*models.User, error) {
	if g.Policy != p.fingerprint || g.Expires <= time.Now().Unix() || g.UserID <= 2 {
		return nil, errInvalid
	}
	i := slices.IndexFunc(p.Accounts, func(a account) bool { return a.UserID == g.UserID })
	if i < 0 {
		return nil, errInvalid
	}
	u, err := user.Mgr.Get(ctx, g.UserID)
	if err != nil || !p.Accounts[i].matches(u) {
		return nil, errInvalid
	}
	u.Password, u.Salt, u.ResetUUID = "", "", ""
	u.GroupIDs = nil
	for _, id := range g.Groups {
		j := slices.IndexFunc(p.Groups, func(m group) bool { return m.ID == id })
		if j < 0 {
			return nil, errInvalid
		}
		found, err := usergroup.Mgr.Get(ctx, id)
		if err != nil || found == nil || found.ID != id || found.GroupType != common.HTTPGroupType || found.GroupName != p.Groups[j].Name {
			return nil, errInvalid
		}
		u.GroupIDs = append(u.GroupIDs, id)
	}
	return u, nil
}

func (a account) matches(u *models.User) bool {
	return u != nil && !u.Deleted && !u.AdminRoleInAuth && !u.SysAdminFlag && u.Username == a.Username && u.UserID == a.UserID && a.UserID > 2
}

// Resume always checks the current mapping, local account, groups and most
// recent login. No cached admin role or grants survive a policy change.
func Resume(req *http.Request, raw any) *models.User {
	value, ok := raw.(string)
	var g grant
	if !ok || json.Unmarshal([]byte(value), &g) != nil || g.Expires <= time.Now().Unix() {
		return nil
	}
	p, err := active(req.Context(), req.Host)
	if err != nil {
		return nil
	}
	u, err := p.resolve(req.Context(), g)
	if err != nil || !current(req.Context(), g.UserID, g.Nonce) {
		return nil
	}
	return u
}

func (p *provider) createSession(w http.ResponseWriter, r *http.Request, g grant) error {
	ctx := r.Context()
	if _, err := p.resolve(ctx, g); err != nil {
		return err
	}
	// Start from a new, cookieless request. Never adopt the caller's SID,
	// privilege-bearing state or session-renewal overrides. Use the configured
	// Harbor session store and logout path with a secure host-only cookie.
	clean, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Origin, nil)
	if err != nil || web.GlobalSessions == nil {
		return errInvalid
	}
	out := httptest.NewRecorder()
	store, err := web.GlobalSessions.SessionStart(out, clean)
	if err != nil || store == nil || store.SessionID(ctx) == "" {
		return errInvalid
	}
	g.Nonce = token()
	encoded, err := json.Marshal(g)
	if err != nil || store.Set(ctx, SessionKey, string(encoded)) != nil {
		return errInvalid
	}
	if err := setLatest(ctx, g.UserID, g.Nonce); err != nil {
		return err
	}
	store.SessionRelease(ctx, out)
	http.SetCookie(w, &http.Cookie{Name: config.SessionCookieName, Value: url.QueryEscape(store.SessionID(ctx)),
		Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return nil
}
