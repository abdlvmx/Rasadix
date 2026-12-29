package edition

import "sync/atomic"

// One server and one shared set of compiled web templates per process.
var standard atomic.Bool

func Enabled() bool      { return Events && !standard.Load() }
func SetStandard(v bool) { standard.Store(v) }
