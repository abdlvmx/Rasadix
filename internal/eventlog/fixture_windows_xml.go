//go:build integration && !standard

package eventlog

// WindowsXMLFixture exercises the native reader's XML selection path with
// synthetic, non-localized input on any test host. Never reads a live log.
func WindowsXMLFixture(profile, channel, stream, raw string) (*Event, error) {
	_, event, err := parseWindowsEvent(raw, channel, stream, profile == WindowsExtended)
	return event, err
}
