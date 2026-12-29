//go:build integration && !standard && linux

package eventlog

import "context"

// FixtureReader is built only by integration tests. Never read the host journal.
func FixtureReader(path string) func(context.Context, string, string, Cursor, int) (ReadResult, error) {
	return func(ctx context.Context, _ string, channel string, cursor Cursor, limit int) (ReadResult, error) {
		return readJournal(ctx, channel, cursor, limit, func(ctx context.Context, args []string, visit func(journalEntry) bool) error {
			args[0] = "--file=" + path
			return journalctl(ctx, args, visit)
		})
	}
}

// ExtendedFixtureReader never inspects the system account or configuration files.
func ExtendedFixtureReader(journal, root string) func(context.Context, string, string, Cursor, int) (ReadResult, error) {
	read := FixtureReader(journal)
	return func(ctx context.Context, _ string, channel string, cursor Cursor, limit int) (ReadResult, error) {
		if channel == "Accounts" || channel == "SSHConfig" || channel == "SystemFiles" {
			return readIntegrity(ctx, root, channel, cursor, limit)
		}
		return read(ctx, "", channel, cursor, limit)
	}
}
