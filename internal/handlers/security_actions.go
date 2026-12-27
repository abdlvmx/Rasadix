//go:build securityevents

package handlers

import (
	"context"
	"fmt"
	"strings"

	"rasadix/internal/securityevents"
)

// Reserved internal codes are excluded from both public tracking endpoints.
func incidentCode(key string) string { return "EV-" + strings.ToUpper(key) }

func (a *App) ticketFindingID(ctx context.Context, code string) int64 {
	key, ok := strings.CutPrefix(code, "EV-")
	if !ok || a.Events == nil {
		return 0
	}
	id, _ := a.Events.TicketFinding(ctx, strings.ToLower(key))
	return id
}

func (a *App) processIncidentActions(ctx context.Context, send func(string)) error {
	actions, err := a.Events.PendingActions(ctx)
	if err != nil {
		return err
	}
	var messages []string
	defer func() {
		if len(messages) > 0 {
			send("Новые инциденты Linux в Rasadix Events\n\n" + strings.Join(messages, "\n"))
		}
	}()
	for _, action := range actions {
		link := fmt.Sprintf("/events/findings/%d", action.FindingID)
		if action.Ticket {
			err = a.createIncidentTicket(ctx, action)
			if err != nil {
				return err
			}
		}
		completed, err := a.Events.CompleteAction(ctx, action)
		if err != nil {
			return err
		}
		if completed && action.Email {
			messages = append(messages, securityevents.SeverityLabel(action.Severity)+" · "+link)
		}
	}
	return nil
}

func (a *App) createIncidentTicket(ctx context.Context, action securityevents.Action) error {
	link := fmt.Sprintf("/events/findings/%d", action.FindingID)
	priority := "normal"
	if action.Severity == "high" {
		priority = "high"
	}
	// The helpdesk has a wider audience than Events. Never copy device,
	// account, address, rule or evidence into the ticket.
	_, err := a.DB.ExecContext(ctx, `INSERT INTO tickets(code,title,description,category,priority,reporter_name)
    VALUES(?,?,?,?,?,'Rasadix Events') ON CONFLICT(code) DO NOTHING`, incidentCode(action.Key),
		fmt.Sprintf("Проверить инцидент Linux №%d", action.FindingID),
		"Администратору или аналитику Events нужно проверить карточку "+link+". Оставляйте сведения о событии только в карточке.",
		"Программное обеспечение", priority)
	return err
}
