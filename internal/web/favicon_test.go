package web

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Значок вкладки рисуется отдельной командой (cmd/icongen) и при обычной сборке
// не перерисовывается: он лежит в репозитории готовым. Значит, разойтись с
// интерфейсом или пропасть он может молча — эти проверки за тем и стоят.

// Первый контур — сокол K2, второй — надпись P. В favicon остаётся только знак.
func TestRasadixBrandPaths(t *testing.T) {
	path := regexp.MustCompile(`<path[^>]*\sd="([^"]+)"`)
	paths := func(name string) [][][]byte {
		raw, err := StaticFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return path.FindAllSubmatch(raw, -1)
	}
	light, dark, icon := paths("rasadix-light.svg"), paths("rasadix-dark.svg"), paths("favicon.svg")
	if len(light) != 2 || len(dark) != 2 || len(icon) != 1 {
		t.Fatal("неожиданное число контуров логотипа")
	}
	if !bytes.Equal(light[0][1], dark[0][1]) || !bytes.Equal(light[0][1], icon[0][1]) || !bytes.Equal(light[1][1], dark[1][1]) {
		t.Error("контуры светлого и тёмного логотипов и favicon разошлись")
	}
	for _, page := range []string{"layout", "login", "setup", "help", "help_track"} {
		body, err := fsys.ReadFile("templates/" + page + ".html")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte("/static/rasadix-dark.svg")) || !bytes.Contains(body, []byte("/static/rasadix-light.svg")) {
			t.Errorf("%s: логотип Rasadix не подключён", page)
		}
	}
}

// Страниц с собственным <head> пять: общий layout и четыре цельных (вход,
// первый запуск, портал заявок и отслеживание). Появление шестой — обычное
// дело, и она не должна выйти с пустой вкладкой.
func TestEveryHeadAsksForFavicon(t *testing.T) {
	entries, err := os.ReadDir("templates")
	if err != nil {
		t.Fatalf("каталог templates: %v", err)
	}
	heads := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".html") {
			continue
		}
		b, err := os.ReadFile(filepath.Join("templates", e.Name()))
		if err != nil {
			t.Fatalf("чтение %s: %v", e.Name(), err)
		}
		src := string(b)
		if !strings.Contains(src, "<head>") {
			continue // страница внутри layout, свой <head> ей не нужен
		}
		heads++
		if !strings.Contains(src, `rel="icon"`) {
			t.Errorf("%s: своя <head>, но значок вкладки не запрошен — "+
				`добавьте <link rel="icon" href="/static/favicon.svg" type="image/svg+xml">`,
				e.Name())
		}
	}
	if heads == 0 {
		t.Fatal("ни одной страницы с собственной <head> — проверка ничего не проверила")
	}
}

// Запасной растровый значок для браузеров, которые не берут SVG. Проверяем, что
// файл вообще разбирается и в нём те грани, которых от него ждут: испорченный
// или обрезанный .ico внешне неотличим от целого.
func TestFaviconICOHasExpectedSizes(t *testing.T) {
	raw, err := StaticFile("favicon.ico")
	if err != nil {
		t.Fatalf("чтение favicon.ico: %v", err)
	}
	sizes := icoSizes(t, raw)
	want := []int{16, 32, 48}
	if len(sizes) != len(want) {
		t.Fatalf("граней %d, ожидалось %d: %v", len(sizes), len(want), sizes)
	}
	for i, s := range want {
		if sizes[i] != s {
			t.Errorf("грань %d: %d вместо %d", i, sizes[i], s)
		}
	}
}

// icoSizes разбирает заголовок .ico и заодно убеждается, что данные каждой
// грани целиком лежат в файле.
func icoSizes(t *testing.T, raw []byte) []int {
	t.Helper()
	if len(raw) < 6 || binary.LittleEndian.Uint16(raw[0:2]) != 0 ||
		binary.LittleEndian.Uint16(raw[2:4]) != 1 {
		t.Fatal("это не .ico: не совпала сигнатура")
	}
	n := int(binary.LittleEndian.Uint16(raw[4:6]))
	if len(raw) < 6+16*n {
		t.Fatal(".ico обрезан: не хватает таблицы граней")
	}
	var out []int
	for i := 0; i < n; i++ {
		e := raw[6+16*i : 6+16*(i+1)]
		side := int(e[0])
		if side == 0 {
			side = 256 // 256 в байт не помещается и пишется нулём
		}
		size := binary.LittleEndian.Uint32(e[8:12])
		off := binary.LittleEndian.Uint32(e[12:16])
		if int(off)+int(size) > len(raw) {
			t.Fatalf(".ico обрезан: грань %dx%d выходит за конец файла", side, side)
		}
		out = append(out, side)
	}
	return out
}
