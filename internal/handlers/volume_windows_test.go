package handlers

import "testing"

// Копия на том же диске, что и база, от отказа диска не спасает — а ради него
// копии и заводят.
func TestBackupSameVolume(t *testing.T) {
	s := backupState{Dir: `C:\ProgramData\NetAdmin\backups`}
	if !s.SameVolume(`C:\ProgramData\NetAdmin\netadmin.db`) {
		t.Error("один диск не распознан")
	}
	if s.SameVolume(`D:\backup\netadmin.db`) {
		t.Error("разные диски приняты за один")
	}

	// Сетевая папка — другой том, и это как раз то, чего мы хотим.
	unc := backupState{Dir: `\\nas\backups`}
	if unc.SameVolume(`C:\ProgramData\NetAdmin\netadmin.db`) {
		t.Error("сетевая папка принята за тот же диск")
	}
	// Каталог не определён — судить не о чем, и молчание лучше догадки.
	if (backupState{}).SameVolume(`C:\netadmin.db`) {
		t.Error("вывод сделан без каталога копий")
	}
}
