//go:build integration && securityevents && linux

package eventlog

import "context"

// FixtureReader is built only by integration tests. Never read the host journal.
func FixtureReader(path string) func(context.Context, string, Cursor, int) (ReadResult, error) {
	return func(ctx context.Context, channel string, cursor Cursor, limit int) (ReadResult, error) {
		return readJournal(ctx, channel, cursor, limit, func(ctx context.Context, args []string, visit func(journalEntry) bool) error {
			args[0] = "--file=" + path
			return journalctl(ctx, args, visit)
		})
	}
}
