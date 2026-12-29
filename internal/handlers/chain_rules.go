//go:build !standard

package handlers

import (
	"fmt"
	"net/http"
	"rasadix/internal/auth"
	"rasadix/internal/securityevents"
	"rasadix/internal/web"
	"strconv"
	"strings"
)

type chainPanel struct {
	Presets []securityevents.ChainRule
	Slots   [6]string
	Rules   []securityevents.ChainRule
	Draft   securityevents.ChainRule
	Results []securityevents.ChainIncident
	Days    int
	Preview bool
}

func (a *App) chainPanelPage(w http.ResponseWriter, r *http.Request, data eventsPageData) {
	if a.scope != nil {
		http.Error(w, "Требуется доступ ко всем устройствам", 403)
		return
	}
	ctx := r.Context()
	rules, err := a.Events.ChainRules(ctx)
	if err != nil {
		findingError(w, err)
		return
	}
	data.Sources, _, err = a.Events.Sources(ctx)
	if err != nil {
		findingError(w, err)
		return
	}
	data.ChainPanel.Rules = rules
	data.ChainPanel.Presets = securityevents.ScenarioPresets()
	if !data.ChainPanel.Preview {
		data.ChainPanel.Draft = securityevents.NewChainRule()
		if raw := r.URL.Query().Get("preset"); raw != "" {
			if raw == "new" {
				draft := data.ChainPanel.Presets[0]
				draft.Name = ""
				draft.Steps = nil
				draft.Distinct = ""
				draft.Threshold = 1
				if signal := r.URL.Query().Get("signal"); signal != "" {
					source, err := strconv.ParseInt(r.URL.Query().Get("source_id"), 10, 64)
					if err != nil || source < 0 || len(signal) > 64 {
						http.Error(w, "Некорректный источник", 400)
						return
					}
					draft.Name = "Событие · " + signal
					draft.Steps = []string{signal}
					draft.Group = r.URL.Query().Get("group")
					draft.Sources = []int64{source}
				}
				data.ChainPanel.Draft = draft
			} else {
				n, err := strconv.Atoi(raw)
				if err != nil || n < 0 || n >= len(data.ChainPanel.Presets) {
					http.NotFound(w, r)
					return
				}
				data.ChainPanel.Draft = data.ChainPanel.Presets[n]
			}
		}
		if id := r.URL.Query().Get("edit"); id != "" {
			for _, rule := range rules {
				if strconv.FormatInt(rule.ID, 10) == id {
					data.ChainPanel.Draft = rule
					break
				}
			}
			if data.ChainPanel.Draft.ID == 0 {
				http.NotFound(w, r)
				return
			}
		}
	}
	copy(data.ChainPanel.Slots[:], data.ChainPanel.Draft.Steps)
	w.Header().Set("Cache-Control", "no-store")
	web.RenderPage(w, "securityevents", data)
}

func (a *App) changeChainRule(w http.ResponseWriter, r *http.Request) {
	u, ok := a.eventsAdminAccess(w, r)
	if !ok {
		return
	}
	if a.scope != nil {
		http.Error(w, "Требуется доступ ко всем устройствам", 403)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Ошибка формы", 400)
		return
	}
	v := r.PostForm.Get
	invalid := false
	number := func(raw string) int64 {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			invalid = true
		}
		return n
	}
	rule := securityevents.ChainRule{
		ID: number(v("id")), Revision: number(v("revision")),
		Name: v("name"), Match: v("match"), Severity: v("severity"),
		Threshold: int(number(v("threshold"))), Minutes: int(number(v("minutes"))),
		RequirePrivilege: v("require") == "1", Enabled: v("enabled") == "1",
		ExceptIP: v("except_ip"), ExceptUser: v("except_user"), ExceptHost: v("except_host"),
	}
	if rule.Match == "scenario" {
		rule.Scenario = securityevents.Scenario{Group: v("group"), Distinct: v("distinct"), Outside: v("outside") == "1", Weekdays: v("weekdays") == "1", Start: v("start"), End: v("end"), Zone: strings.TrimSpace(v("zone"))}
		for _, step := range r.PostForm["step"] {
			if k := strings.ToLower(strings.TrimSpace(step)); k != "" {
				rule.Steps = append(rule.Steps, k)
			}
		}
	} else {
		rule.After = int(number(v("after")))
	}
	for _, raw := range r.PostForm["source"] {
		rule.Sources = append(rule.Sources, number(raw))
	}
	if invalid {
		http.Error(w, "Проверьте числовые поля", 400)
		return
	}
	switch v("action") {
	case "preview":
		days, _ := strconv.Atoi(v("days"))
		hits, err := a.Events.PreviewChain(r.Context(), rule, days)
		if err != nil {
			findingError(w, err)
			return
		}
		a.chainPanelPage(w, r, eventsPageData{User: u, Active: "securityevents", Tab: "chains", Navigation: eventsNavigationFor(nil), HTTPS: eventsNativeTLSConfigured(r), ChainPanel: chainPanel{Draft: rule, Preview: true, Results: hits, Days: days}})
	case "save":
		id, err := a.Events.SaveChainRule(r.Context(), rule)
		if err != nil {
			findingError(w, err)
			return
		}
		auth.LogAction(a.DB, u.ID, "events_chain_rule", fmt.Sprint(id), fmt.Sprintf("revision=%d enabled=%t", rule.Revision+1, rule.Enabled))
		http.Redirect(w, r, fmt.Sprintf("/events?tab=chains&edit=%d&message=Сохранено", id), 303)
	default:
		http.Error(w, "Неизвестное действие", 400)
	}
}
