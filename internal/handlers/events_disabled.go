//go:build !securityevents

package handlers

import (
	"context"
	"net/http"
)

type eventsStore struct{}

func (a *App) registerEventsRoutes(*http.ServeMux)          {}
func (a *App) StartEvents(string) (func(), error)           { return func() {}, nil }
func (a *App) eventsIssueGroups(*http.Request) []issueGroup { return nil }

func (a *App) ticketFindingID(context.Context, string) int64 { return 0 }
