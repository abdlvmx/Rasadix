//go:build !standard

package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"rasadix/internal/securityevents"
)

type incidentDevice struct {
	Present                                              bool
	IP, MAC, OS, Version, Location, Employee, Department string
	Protection                                           []string
}

type incidentTicket struct {
	ID           int64
	Title, State string
	Direct       bool
}

type incidentContext struct {
	Device  incidentDevice
	History []findingRow
	Tickets []incidentTicket
	Checks  []string
}

func (a *App) loadIncidentContext(r *http.Request, data *findingPageData) error {
	ctx := r.Context()
	f := data.Finding
	data.Checks = investigationChecks(f.RuleID)
	d := &data.Device
	err := a.DB.QueryRowContext(ctx, `SELECT coalesce(d.ip_address,''),coalesce(d.mac_address,''),
 coalesce(d.os_type,''),coalesce(d.os_version,''),coalesce(d.location,''),
 coalesce(e.full_name,''),coalesce(dep.name,'')
 FROM devices d LEFT JOIN employees e ON e.id=d.employee_id
 LEFT JOIN departments dep ON dep.id=e.department_id
 WHERE d.id=? AND `+a.deviceScopeSQL("d.id"), f.DeviceID).Scan(&d.IP, &d.MAC, &d.OS, &d.Version, &d.Location, &d.Employee, &d.Department)
	if err == nil {
		d.Present = true
		if strings.Contains(strings.ToLower(d.Version), strings.ToLower(d.OS)) {
			d.OS = ""
		}
		d.Protection, err = a.protectionInventory(ctx, f.DeviceID)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) || a.scope != nil {
		return err
	}
	// Latest other cards, including resolved ones. Keep current inventory out
	// of the evidence store, ticket descriptions and notifications.
	recent, err := a.Events.Findings(ctx, securityevents.FindingFilter{DeviceID: f.DeviceID, Status: "all", Limit: 6})
	if err != nil {
		return err
	}
	for _, item := range recent {
		if item.ID != f.ID {
			data.History = append(data.History, findingView(item, "", ""))
			if len(data.History) == 5 {
				break
			}
		}
	}
	if !data.User.IsAdmin() {
		return nil
	}
	return a.loadIncidentTickets(ctx, data)
}

// A software or service inventory identifies a product, not real-time health.
// Do not expose paths, command arguments or unrelated inventory.
func (a *App) protectionInventory(ctx context.Context, id int64) ([]string, error) {
	rows, err := a.DB.QueryContext(ctx, `SELECT name,coalesce(version,''),'ПО' FROM software WHERE device_id=? AND
 (name LIKE 'Kaspersky Endpoint Security%' OR name LIKE 'Microsoft Defender Antivirus%' OR name LIKE 'ESET Endpoint%' OR name LIKE 'ClamAV%' OR name LIKE 'Dr.Web Security Space%')
 UNION SELECT name,coalesce(start_type,''),'Служба' FROM services WHERE device_id=? AND
 (lower(name) IN ('windefend','avp','ekrn','kesl','kesl.service','clamav-daemon.service','clamd.service','drwebd.service') OR display_name LIKE 'Kaspersky Endpoint Security%')
 ORDER BY 3,1 LIMIT 8`, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []string
	for rows.Next() {
		var name, detail, kind string
		if err = rows.Scan(&name, &detail, &kind); err != nil {
			return nil, err
		}
		item := kind + " · " + name
		if detail != "" {
			if kind == "Служба" {
				detail = "режим запуска " + detail
			}
			item += " · " + detail
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *App) loadIncidentTickets(ctx context.Context, data *findingPageData) error {
	// Automatic tickets have a private random code, not a public device ID.
	direct := ""
	key, err := a.Events.TicketKey(ctx, data.Finding.ID)
	if err == nil {
		direct = incidentCode(key)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	args := []any{direct, data.Finding.DeviceID, direct}
	condition := "device_id=? OR code=NULLIF(?,'')"
	for _, prev := range data.History {
		k, err := a.Events.TicketKey(ctx, prev.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		condition += " OR code=?"
		args = append(args, incidentCode(k))
	}
	rows, err := a.DB.QueryContext(ctx, `SELECT id,coalesce(title,''),coalesce(status,'new'),coalesce(code=NULLIF(?,''),0) AS direct
 FROM tickets WHERE `+condition+` ORDER BY direct DESC,id DESC LIMIT 6`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var item incidentTicket
		if err = rows.Scan(&item.ID, &item.Title, &item.State, &item.Direct); err != nil {
			return err
		}
		item.State = statusLabel(item.State)
		data.Tickets = append(data.Tickets, item)
	}
	return rows.Err()
}

func investigationChecks(rule string) []string {
	switch rule {
	case "failed_logons", "linux_ssh_failures":
		return []string{"Сверьте IP и время отказов с обычными подключениями пользователя.", "Проверьте, был ли затем успешный вход с того же адреса."}
	case "windows_logon_success", "linux_ssh_success":
		return []string{"Уточните у владельца учётной записи, выполнял ли он вход с этого IP.", "Сопоставьте время входа с последующими изменениями групп и служб."}
	case "windows_user_created", "linux_user_created":
		return []string{"Найдите согласованную заявку на создание учётной записи.", "Уточните владельца и проверьте выданные права."}
	case "windows_group_added", "linux_group_added":
		return []string{"Сверьте участника и группу с заявкой на предоставление доступа.", "Уточните, кто согласовал изменение и на какой срок."}
	case "windows_locked":
		return []string{"Проверьте предшествующие отказы входа и источники подключений.", "Уточните, не используют ли службы устаревшие учётные данные."}
	case "linux_ssh_config":
		return []string{"Сравните настройки SSH с утверждённой копией на сервере.", "Проверьте, какие способы входа и пользователи теперь разрешены."}
	case "linux_system_file":
		return []string{"Сверьте файл с доверенной копией и журналом обновлений.", "Проверьте владельца файла и права доступа."}
	case "linux_sudo":
		return []string{"Сопоставьте отказы с сеансом пользователя и плановыми работами.", "Проверьте согласованные права sudo."}
	case "linux_service":
		return []string{"Сверьте время сбоя с обслуживанием сервера.", "Проверьте журнал службы и её текущее состояние."}
	case "service_installed":
		return []string{"Сверьте имя службы с заявками на установку ПО.", "На устройстве проверьте издателя и цифровую подпись исполняемого файла."}
	case "log_cleared":
		return []string{"Уточните причину очистки и инициатора в журнале Windows.", "Сопоставьте время с резервными копиями журналов и разрывами сбора."}
	case "windows_shutdown":
		return []string{"Сверьте время перезапуска с планом обслуживания.", "Проверьте питание и записи об ошибках системы перед выключением."}
	case "linux_agent", "windows_agent":
		return []string{"Проверьте плановые работы, питание и доступность устройства.", "Уточните состояние службы агента, соединения с сервером и сертификата HTTPS."}
	default:
		return []string{"Сверьте подтверждающие события с плановыми работами."}
	}
}
