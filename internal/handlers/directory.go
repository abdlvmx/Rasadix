package handlers

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/directory"
	"rasadix/internal/web"
)

type directoryPage struct {
	User                     *auth.User
	Active, Message, Problem string
	Config                   config.Directory
	Demo, Ready              bool
	Plan                     *directory.Plan
}

func (a *App) DirectoryPage(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(a.DB, r)
	if u == nil || !u.IsAdmin() || u.DeviceRestricted {
		http.Error(w, "forbidden", 403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	cfg := config.Load()
	c := cfg.Directory
	if c.Kind == "" {
		c.Kind = "ad"
	}
	d := directoryPage{User: u, Active: "settings", Demo: a.Demo, Ready: directory.Valid(c)}
	if a.Demo && r.Method != "GET" {
		http.Error(w, "Деморежим", 403)
		return
	}
	defer func() { c.Password = ""; d.Config = c; web.RenderPage(w, "directory", d) }()
	if a.Demo {

		c = config.Directory{Kind: "ad", URL: "ldaps://dc01.example.org", Base: "OU=Office,DC=example,DC=org", Bind: "sync@example.org", Accounts: true}
		people := []directory.Person{
			{Key: "1", Name: "Анна Власова", Login: "a.vlasova", Dept: "Финансы", Email: "a.vlasova@example.org"},
			{Key: "2", Name: "Игорь Белов", Login: "i.belov", Dept: "ИТ", Email: "i.belov@example.org"},
			{Key: "3", Name: "Ольга Ларина", Login: "o.larina", Dept: "Логистика", Disabled: true},
			{Key: "4", Name: "Роман Орлов", Login: "admin", Dept: "ИТ"},
		}
		plan, err := directory.Sync(r.Context(), a.DB, c, people, "")
		if err != nil {
			d.Problem = "Ошибка демонстрации"
			return
		}
		d.Plan = &plan
		return
	}
	if r.Method == "GET" {
		return
	}
	action := r.PostFormValue("action")
	switch action {
	case "save":
		f := func(key string) string { return strings.TrimSpace(r.PostFormValue(key)) }
		next := config.Directory{Kind: f("kind"), URL: f("url"), Base: f("base"), Bind: f("bind"), Password: r.PostFormValue("password"), Accounts: f("accounts") == "on"}
		if next.Password == "" && next.URL == c.URL && next.Bind == c.Bind {
			next.Password = c.Password
		}
		if !directory.Valid(next) {
			d.Problem = "Проверьте адрес ldaps://, Base DN и логин. После смены сервера или логина введите пароль заново."
			return
		}
		cfg.Directory = next
		if err := config.Save(cfg); err != nil {
			d.Problem = "Не удалось сохранить подключение."
			return
		}
		c = next
		d.Ready = true
		auth.LogAction(a.DB, u.ID, "update_settings", "directory", "")
		d.Message = "Подключение сохранено. Запустите просмотр для проверки каталога."
	case "preview", "apply":
		token := ""
		if action == "apply" {
			token = r.PostFormValue("token")
			if token == "" {
				d.Problem = "Сначала запустите просмотр."
				return
			}
		}
		people, err := directory.Read(r.Context(), c)
		if err != nil {
			d.Problem = err.Error()
			return
		}
		plan, err := directory.Sync(r.Context(), a.DB, c, people, token)
		if err == directory.ErrChanged {
			d.Problem = err.Error()
			return
		}
		if err != nil {
			log.Printf("directory sync: %v", err)
			d.Problem = "Не удалось обработать каталог. Изменения отменены."
			return
		}
		if token == "" {
			d.Plan = &plan
			return
		}
		d.Message = fmt.Sprintf("Синхронизация завершена. Создано сотрудников — %d, обновлено — %d, новых отделов — %d, учётных записей — %d, пропущено — %d.", plan.New, plan.Updated, plan.Departments, plan.Accounts, plan.Skipped)
		auth.LogAction(a.DB, u.ID, "directory_sync", "directory", d.Message)
	default:
		d.Problem = "Неизвестное действие."
	}
}
