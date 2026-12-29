package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShortcutNameAfterRebrand(t *testing.T) {
	public := t.TempDir()
	t.Setenv("PUBLIC", public)
	desktop := filepath.Join(public, "Desktop")
	if err := os.Mkdir(desktop, 0700); err != nil {
		t.Fatal(err)
	}
	if got := shortcutPath(); got != filepath.Join(desktop, "Rasadix.url") {
		t.Fatalf("ярлык новой установки: %s", got)
	}
	legacy := filepath.Join(desktop, "NetAdmin.url")
	if err := os.WriteFile(legacy, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := shortcutPath(); got != legacy {
		t.Fatalf("при обновлении появится второй ярлык: %s", got)
	}
}

// Ярлык на рабочем столе — то, чем человек открывает панель каждый день. Без
// строки IconFile Windows рисует .url значком браузера по умолчанию, и Rasadix
// лежит среди случайных закладок неотличимо от них.
func TestShortcutCarriesIcon(t *testing.T) {
	const exe = `C:\ProgramData\NetAdmin\netadmin.exe`
	body := shortcutBody(exe)

	for _, want := range []string{
		"[InternetShortcut]",
		"URL=http://127.0.0.1:8765/",
		"IconFile=" + exe,
		"IconIndex=0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("в ярлыке нет строки %q:\n%s", want, body)
		}
	}
	// .url разбирает и оболочка, и старые диалоги, а они ждут именно CRLF
	if strings.Contains(strings.ReplaceAll(body, "\r\n", ""), "\n") {
		t.Errorf("в ярлыке есть перевод строки без возврата каретки:\n%q", body)
	}
}

// Ресурсы сервера и агента обновляются отдельно от ICO. Проверяем каждую
// грань, чтобы забытая пересборка была видна до выпуска Windows-версии.
func TestAppIconIsBuiltIn(t *testing.T) {
	raw, err := os.ReadFile("rasadix.ico")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"rsrc_windows_amd64.syso", filepath.Join("..", "agent", "rsrc_windows_amd64.syso")} {
		t.Run(p, func(t *testing.T) {
			resource, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			for side, frame := range iconFrames(t, raw) {
				if !bytes.Contains(resource, frame) {
					t.Errorf("%s: обновите ресурс %d px через rsrc", p, side)
				}
			}
		})
	}
}

func iconFrames(t *testing.T, raw []byte) map[int][]byte {
	t.Helper()
	if len(raw) < 6 || binary.LittleEndian.Uint16(raw[2:4]) != 1 {
		t.Fatal("это не .ico: не совпала сигнатура")
	}
	n := int(binary.LittleEndian.Uint16(raw[4:6]))
	if len(raw) < 6+16*n {
		t.Fatal(".ico обрезан: не хватает таблицы граней")
	}

	got := map[int][]byte{}
	for i := 0; i < n; i++ {
		e := raw[6+16*i : 6+16*(i+1)]
		side := int(e[0])
		if side == 0 {
			side = 256 // 256 в байт не помещается и пишется нулём
		}
		size := binary.LittleEndian.Uint32(e[8:12])
		off := binary.LittleEndian.Uint32(e[12:16])
		if size == 0 || uint64(off)+uint64(size) > uint64(len(raw)) {
			t.Fatalf(".ico обрезан: грань %dx%d выходит за конец файла", side, side)
		}
		got[side] = raw[off : off+size]
	}

	return got
}

// Грани значка перечислены явно: Windows выбирает ближайший размер.
func TestAppIconHasAllSizes(t *testing.T) {
	raw, err := os.ReadFile("rasadix.ico")
	if err != nil {
		t.Fatal(err)
	}
	got := iconFrames(t, raw)
	// 16 — панель задач и списки, 32 — «Проводник», 48 — рабочий стол,
	// 256 — режим крупных значков, остальные — масштаб экрана 125/150/200%.
	for _, side := range []int{16, 20, 24, 32, 40, 48, 64, 96, 128, 256} {
		if len(got[side]) == 0 {
			t.Errorf("в значке нет грани %dx%d", side, side)
		}
	}
}
