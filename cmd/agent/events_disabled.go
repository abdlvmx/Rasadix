//go:build standard || (!windows && !linux)

package main

import "context"

func startEventWorker(context.Context) func() { return func() {} }
