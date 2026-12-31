package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/edition"
	"rasadix/internal/web"
)

// Root — / : направляет на setup/login/dashboard.
func (a *App) Root(w http.ResponseWriter, r *http.Request) {
	if !auth.HasUsers(a.DB) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	user := auth.CurrentUser(a.DB, r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if edition.Enabled() && user.CanAnalyzeEvents() && a.mode != nil {
		http.Redirect(w, r, "/events?tab=center", http.StatusFound)
		return
	}
	if edition.Enabled() && user.Role == "analyst" {
		http.Redirect(w, r, "/events", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// LoginPage — GET /login.
func (a *App) LoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	a.clearMFAChallenge(w, r)
	if !auth.HasUsers(a.DB) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	web.Render(w, "login.html", map[string]any{"Error": "", "CSRF": csrfToken(r)})
}

// Login — POST /login.
func (a *App) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !auth.HasUsers(a.DB) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	ip := clientIP(r)
	_ = r.ParseForm()
	username := r.FormValue("username")
	password := r.FormValue("password")

	// блокировки: по IP и по учётной записи
	if d := loginLimiter.blockedFor(ip); d > 0 {
		web.Render(w, "login.html", map[string]any{
			"Error": fmt.Sprintf("Слишком много попыток входа. Повторите через %d мин.", int(d.Minutes())+1), "CSRF": csrfToken(r)})
		return
	}
	if d := userLockout.blockedFor(username); d > 0 {
		web.Render(w, "login.html", map[string]any{
			"Error": fmt.Sprintf("Учётная запись временно заблокирована. Повторите через %d мин.", int(d.Minutes())+1), "CSRF": csrfToken(r)})
		return
	}

	var id int64
	var hash string
	err := a.DB.QueryRow(
		"SELECT id, password_hash FROM users WHERE username=? AND is_active=1 AND (? OR role<>'analyst')", username, edition.Enabled()).Scan(&id, &hash)
	// Пароль сверяем всегда, даже когда учётки нет: иначе быстрый отказ выдавал
	// бы существующие логины — по времени ответа их можно перебрать.
	ok := false
	if err != nil {
		auth.VerifyDummy(password)
	} else {
		ok = auth.VerifyPassword(password, hash)
	}
	if !ok {
		loginLimiter.fail(ip)
		userLockout.fail(username)
		auth.LogAction(a.DB, 0, "login_failed", username, ip)
		web.Render(w, "login.html", map[string]any{"Error": "Неверный логин или пароль", "CSRF": csrfToken(r)})
		return
	}
	enabled, err := a.mfa().Enabled(id)
	if err != nil {
		http.Error(w, "Проверка входа недоступна. Повторите позже.", http.StatusServiceUnavailable)
		return
	}
	if enabled {
		if !mfaTransportAllowed(r) {
			web.Render(w, "login.html", map[string]any{"Error": "Для двухфакторного входа откройте сервер по HTTPS.", "CSRF": csrfToken(r)})
			return
		}
		a.clearMFAChallenge(w, r)
		challenge, e := a.mfa().BeginChallenge(id, hash)
		if e != nil {
			web.Render(w, "login.html", map[string]any{"Error": mfaError(e), "CSRF": csrfToken(r)})
			return
		}
		if c, e := r.Cookie("session"); e == nil {
			auth.DeleteSession(a.DB, c.Value)
		}
		clearSessionCookie(w, r)
		setMFACookie(w, r, challenge)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	loginLimiter.reset(ip)
	userLockout.reset(username)
	a.clearMFAChallenge(w, r)
	// защита от session fixation: гасим любую прежнюю сессию из cookie и выдаём новую
	if c, e := r.Cookie("session"); e == nil && c.Value != "" {
		auth.DeleteSession(a.DB, c.Value)
	}
	token, err := auth.CreatePasswordSession(a.DB, id, hash)
	if err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	auth.LogAction(a.DB, id, "login", "session", ip)
	setSessionCookie(w, token, r)
	http.Redirect(w, r, a.loginDestination(id), http.StatusSeeOther)
}

// SetupPage — GET /setup.
func (a *App) SetupPage(w http.ResponseWriter, r *http.Request) {
	if auth.HasUsers(a.DB) {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	system, low := resources()
	web.Render(w, "setup.html", map[string]any{
		"System": system, "Low": low,
		"Error":            "",
		"OrganizationName": config.Load().OrganizationName,
		"Standard":         !edition.Enabled(),
		"CSRF":             csrfToken(r),
	})
}

var setupMu sync.Mutex

// Setup — POST /setup: создаёт первого администратора.
func (a *App) Setup(w http.ResponseWriter, r *http.Request) {
	setupMu.Lock()
	defer setupMu.Unlock()
	if auth.HasUsers(a.DB) {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	_ = r.ParseForm()
	orgName := strings.TrimSpace(r.FormValue("organization_name"))
	if orgName == "" {
		orgName = config.DefaultOrgName
	}
	username := strings.TrimSpace(r.FormValue("username"))
	fullName := strings.TrimSpace(r.FormValue("full_name"))
	password := r.FormValue("password")

	if len(username) < 3 || auth.WeakPassword(password) {
		system, low := resources()
		web.Render(w, "setup.html", map[string]any{
			"Error":  "Логин — от 3 символов; пароль — от 8 символов, обязательно с буквами и цифрами.",
			"System": system, "Low": low, "OrganizationName": orgName,
			"Standard": r.PostFormValue("mode") == "standard", "Username": username, "FullName": fullName,
			"CSRF": csrfToken(r),
		})
		return
	}

	if a.mode != nil && !a.Demo {
		target := r.PostFormValue("mode")
		if target == "" {
			target = "siem"
		}
		if (target != "standard" && target != "siem") || a.switchMode(target) != nil {
			http.Error(w, "Ошибка выбора режима", 503)
			return
		}
	}
	cfg := config.Load()
	cfg.OrganizationName = orgName
	if err := config.Save(cfg); err != nil {
		http.Error(w, "Не удалось сохранить конфигурацию", 503)
		return
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, "hash error", http.StatusInternalServerError)
		return
	}
	res, err := a.DB.Exec(
		`INSERT INTO users (username, full_name, email, role, password_hash)
		 SELECT ?, ?, '', 'admin', ? WHERE NOT EXISTS (SELECT 1 FROM users)`, username, fullName, hash)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		http.Redirect(w, r, "/login", 303)
		return
	}
	id, _ := res.LastInsertId()
	token, _ := auth.CreateSession(a.DB, id)
	auth.LogAction(a.DB, id, "initial_setup", orgName, "")
	setSessionCookie(w, token, r)
	http.Redirect(w, r, a.loginDestination(id), http.StatusSeeOther)
}

// Logout — POST /logout. Именно POST: по GET выход дёргался любой картинкой
// с чужой страницы, и пользователя выкидывало из системы без его участия.
func (a *App) Logout(w http.ResponseWriter, r *http.Request) {
	a.clearMFAChallenge(w, r)
	if c, err := r.Cookie("session"); err == nil {
		auth.DeleteSession(a.DB, c.Value)
	}
	clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusFound)
}
