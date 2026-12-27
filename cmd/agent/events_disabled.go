//go:build !securityevents || (!windows && !linux)

package main

import "context"

func startEventWorker(context.Context) {}
