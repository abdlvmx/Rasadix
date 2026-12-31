package handlers

import (
	"log"
	"net/http"
	"strconv"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/deviceaccess"
	"rasadix/internal/edition"
	"rasadix/internal/tz"
	"rasadix/internal/web"
)

type userRow struct {
	Directory, Locked, NeedsPassword bool
	ID                               int64
	Username                         string
	FullName                         string
	Email                            string
	Role                             string
	IsActive                         int
	CreatedAt                        string
	DeviceScope                      string
}

type usersData struct {
	User     *auth.User
	Active   string
	AllUsers []userRow
	Sessions []auth.SessionView
	Groups   []deviceaccess.Group
}

// UsersPage — GET /users.
func (a *App) UsersPage(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(a.DB, r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	// список логинов, ролей и почты — сведения для администрирования:
	// оператору и наблюдателю они не нужны
	if !user.IsAdmin() {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	var all []userRow
	rows, err := a.DB.Query(`
		SELECT EXISTS(SELECT 1 FROM directory_links WHERE user_id=users.id),
 EXISTS(SELECT 1 FROM directory_links WHERE user_id=users.id AND disabled=1),password_hash='!',id, username, COALESCE(full_name,''), COALESCE(email,''), role, is_active,
		       COALESCE(created_at,''),COALESCE((SELECT mode FROM user_device_access WHERE user_id=users.id),'all')
		FROM users ORDER BY created_at DESC`)
	if err != nil {
		log.Printf("список пользователей: %v", err)
	} else {
		defer rows.Close()
		for rows.Next() {
			var u userRow
			if rows.Scan(&u.Directory, &u.Locked, &u.NeedsPassword, &u.ID, &u.Username, &u.FullName, &u.Email, &u.Role, &u.IsActive, &u.CreatedAt, &u.DeviceScope) == nil {
				if u.Role == "analyst" && !edition.Enabled() {
					continue
				}
				u.CreatedAt = tz.DateTime(u.CreatedAt)
				all = append(all, u)
			}
		}
		// без этой проверки оборванная выборка молча показалась бы неполной
		if err := rows.Err(); err != nil {
			log.Printf("список пользователей: %v", err)
		}
	}
	groups, err := deviceaccess.Groups(r.Context(), a.DB)
	if err != nil {
		accessError(w, err)
		return
	}
	sessions, err := auth.ActiveSessions(a.DB, r)
	if err != nil {
		http.Error(w, "Сессии недоступны", 503)
		return
	}
	for i := range sessions {
		sessions[i].Last = tz.DateTime(sessions[i].Last)
		sessions[i].Expires = tz.DateTime(sessions[i].Expires)
	}
	web.RenderPage(w, "users", usersData{Sessions: sessions, User: user, Active: "users", AllUsers: all, Groups: groups})
}

// CreateUser — POST /users/create (admin).
func (a *App) CreateUser(w http.ResponseWriter, r *http.Request) {
	admin := auth.CurrentUser(a.DB, r)
	if admin == nil || admin.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	f := r.FormValue
	role := f("role")
	if role != "admin" && role != "viewer" && role != "user" && !(role == "analyst" && edition.Enabled()) {
		http.Error(w, "Выберите доступную роль пользователя", http.StatusBadRequest)
		return
	}
	if auth.WeakPassword(f("password")) {
		// слабый пароль — не создаём (клиентский minlength=8 ловит большинство)
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	mode := f("device_access")
	if mode == "" {
		mode = "groups"
	}
	if role == "admin" {
		mode = "all"
	}
	groups, err := deviceaccess.IDs(r.Form["group"], 500)
	if err != nil {
		accessError(w, err)
		return
	}
	hash, err := auth.HashPassword(f("password"))
	if err != nil {
		http.Error(w, "Пароль не сохранён", 500)
		return
	}
	tx, err := a.DB.BeginTx(r.Context(), nil)
	if err != nil {
		accessError(w, err)
		return
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(r.Context(), "INSERT INTO users (username,full_name,email,role,password_hash) VALUES (?,?,?,?,?)", strings.TrimSpace(f("username")), strings.TrimSpace(f("full_name")), strings.TrimSpace(f("email")), role, hash)
	if err != nil {
		http.Error(w, "Пользователь не создан. Проверьте логин.", 409)
		return
	}
	id, err := result.LastInsertId()
	if err == nil {
		err = deviceaccess.InitialScope(r.Context(), tx, id, mode, groups)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), "INSERT INTO audit_log(user_id,action,target,detail) VALUES(?,'create_user',?,?)", admin.ID, f("username"), "device_access="+mode)
	}
	if err != nil {
		accessError(w, err)
		return
	}
	if err = tx.Commit(); err != nil {
		accessError(w, err)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// ToggleUser — POST /users/{id}/toggle (admin).
func (a *App) ToggleUser(w http.ResponseWriter, r *http.Request) {
	admin := auth.CurrentUser(a.DB, r)
	if admin == nil || admin.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var name string
	var active int
	if a.DB.QueryRow("SELECT username, is_active FROM users WHERE id=?", id).Scan(&name, &active) == nil {
		newStatus := 1 - active
		var hash string
		if newStatus == 1 {
			var pending bool
			if err := a.DB.QueryRow("SELECT password_hash='!' FROM users WHERE id=?", id).Scan(&pending); err != nil {
				http.Error(w, "Нет пользователя", 404)
				return
			}
			if pending {
				pw := r.PostFormValue("password")
				if auth.WeakPassword(pw) {
					http.Error(w, "Задайте надёжный локальный пароль длиной от 8 символов", 400)
					return
				}
				var err error
				hash, err = auth.HashPassword(pw)
				if err != nil {
					http.Error(w, "Ошибка пароля", 400)
					return
				}
			}
		}
		res, err := a.DB.Exec(`UPDATE users SET is_active=?,password_hash=CASE WHEN password_hash='!' AND ?<>'' THEN ? ELSE password_hash END
 WHERE id=? AND is_active=? AND (?=0 OR NOT EXISTS(SELECT 1 FROM directory_links WHERE user_id=? AND disabled=1))`, newStatus, hash, hash, id, active, newStatus, id)
		if err != nil {
			http.Error(w, "Ошибка обновления", 500)
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			http.Error(w, "Проверьте состояние пользователя в каталоге", 409)
			return
		}
		if newStatus == 0 {
			// доступ должен пропасть сразу, а не с истечением выданной сессии
			auth.DeleteUserSessions(a.DB, id)
		}
		auth.LogAction(a.DB, admin.ID, "toggle_user", name, "active="+strconv.Itoa(newStatus))
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// DeleteUser — POST /users/{id}/delete (admin, нельзя себя).
func (a *App) DeleteUser(w http.ResponseWriter, r *http.Request) {
	admin := auth.CurrentUser(a.DB, r)
	if admin == nil || admin.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id != admin.ID {
		var name string
		if a.DB.QueryRow("SELECT username FROM users WHERE id=?", id).Scan(&name) == nil {
			a.DB.Exec("DELETE FROM users WHERE id=?", id)
			auth.DeleteUserSessions(a.DB, id) // осиротевшие сессии не оставляем
			auth.LogAction(a.DB, admin.ID, "delete_user", name, "")
		}
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (a *App) ManageAccess(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(a.DB, r)
	if !u.IsAdmin() || a.Demo {
		http.Error(w, "Недостаточно прав", 403)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		http.Error(w, "Некорректный пользователь", 400)
		return
	}
	if r.PostFormValue("action") == "revoke" {
		if !auth.RevokeSession(a.DB, r, id, r.PostFormValue("session_id")) {
			http.Error(w, "Сессия отсутствует или текущая", 409)
			return
		}
		auth.LogAction(a.DB, u.ID, "session_revoke", r.PathValue("id"), "")
	} else {
		role := r.PostFormValue("role")
		allowed := func(s string) bool { return s == "user" || s == "viewer" || (s == "analyst" && edition.Enabled()) }
		old := r.PostFormValue("previous")
		if id == u.ID || !allowed(role) || !allowed(old) || old == role || r.PostFormValue("action") != "role" {
			http.Error(w, "Проверьте роль", 400)
			return
		}
		tx, err := a.DB.BeginTx(r.Context(), nil)
		if err != nil {
			http.Error(w, "База недоступна", 503)
			return
		}
		defer tx.Rollback()
		res, err := tx.Exec("UPDATE users SET role=? WHERE id=? AND role=? AND NOT EXISTS(SELECT 1 FROM directory_links WHERE user_id=?)", role, id, old, id)
		if err != nil {
			http.Error(w, "Ошибка записи", 503)
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			http.Error(w, "Обновите список пользователей", 409)
			return
		}
		if _, err = tx.Exec("DELETE FROM sessions WHERE user_id=?", id); err == nil {
			_, err = tx.Exec("INSERT INTO audit_log(user_id,action,target,detail) VALUES(?,'role_change',?,?)", u.ID, r.PathValue("id"), old+" → "+role)
		}
		if err != nil || tx.Commit() != nil {
			http.Error(w, "Изменение не сохранено", 503)
			return
		}
	}
	http.Redirect(w, r, "/users#sessions", 303)
}
