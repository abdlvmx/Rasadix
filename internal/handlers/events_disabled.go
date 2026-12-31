//go:build standard

package handlers

import (
	"context"
	"net/http"
	"rasadix/internal/auth"
)

type eventsStore struct{}

func (a *App) registerEventsRoutes(*http.ServeMux)          {}
func (a *App) startEvents(string, bool) (func(), error)     { return func() {}, nil }
func (a *App) eventsIssueGroups(*http.Request) []issueGroup { return nil }

func (a *App) ticketFindingID(context.Context, string) int64 { return 0 }

func (a *App) switchMode(string) error                                       { return errNoMode }
func (a *App) disabledRoute(http.ResponseWriter, *http.Request, string) bool { return false }

func (a *App) searchCases(*http.Request, bool, string) []searchItem { return nil }

func (a *App) SeedDemoEvents() error { return nil }

func (a *App) mapSignals(*http.Request, *auth.User) map[int64][3]int { return nil }
