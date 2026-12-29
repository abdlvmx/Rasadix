//go:build !standard

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/securityevents"
	"rasadix/internal/web"
)

func (a *App) changeSource(w http.ResponseWriter, r *http.Request) {
	u, ok := a.eventsAdminAccess(w, r)
	if !ok {
		return
	}
	if !eventsNativeTLSConfigured(r) {
		http.Error(w, "Настройте HTTPS для источников", 403)
		return
	}
	action := r.PostFormValue("action")
	var id int64
	var key string
	var err error
	switch action {
	case "create":
		id, err = a.Events.CreateSource(r.Context(), r.PostFormValue("name"))
	case "issue", "disable":
		id, _ = strconv.ParseInt(r.PostFormValue("id"), 10, 64)
		rev, _ := strconv.ParseInt(r.PostFormValue("revision"), 10, 64)
		if id <= 0 || rev <= 0 {
			http.Error(w, "Некорректный источник", 400)
			return
		}
		key, err = a.Events.ChangeSourceKey(r.Context(), id, rev, action == "issue")
	default:
		http.Error(w, "Некорректное действие", 400)
		return
	}
	if errors.Is(err, securityevents.ErrFindingConflict) {
		http.Error(w, "Проверьте уникальность имени, лимит 200 источников и актуальность страницы.", 409)
		return
	}
	if err != nil {
		findingError(w, err)
		return
	}
	auth.LogAction(a.DB, u.ID, "events_source", fmt.Sprint(id), action)
	if key != "" {
		w.Header().Set("Cache-Control", "no-store")
		web.RenderPage(w, "securityevents", eventsPageData{User: u, Active: "securityevents", Tab: "sources", Navigation: eventsNavigationFor(nil), SourceKey: key, DeviceID: id})
		return
	}
	http.Redirect(w, r, "/events?tab=sources", 303)
}

// This machine endpoint never accepts session cookies as authorization.
func (a *App) ingestExternal(w http.ResponseWriter, r *http.Request) {
	if a.Demo || r.TLS == nil || a.Events == nil {
		http.Error(w, "HTTPS Events required", 403)
		return
	}
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(key) != 64 {
		http.Error(w, "invalid source key", 401)
		return
	}
	if typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); typ != "application/json" {
		http.Error(w, "expected application/json", 415)
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	var event securityevents.ExternalEvent
	if dec.Decode(&event) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid JSON event", 400)
		return
	}
	fresh, err := a.Events.AcceptExternal(r.Context(), key, event)
	switch {
	case errors.Is(err, securityevents.ErrSourceKey):
		http.Error(w, "invalid source key", 401)
	case errors.Is(err, securityevents.ErrInvalid):
		http.Error(w, "invalid event fields", 400)
	case errors.Is(err, securityevents.ErrFindingConflict):
		http.Error(w, "event id conflict", 409)
	case err != nil:
		http.Error(w, "storage unavailable", 503)
	case fresh:
		w.WriteHeader(201)
	default:
		w.WriteHeader(200)
	}
}
