// Команда icongen рисует значок продукта и раскладывает его по местам, где он
// нужен: в сам .exe, во вкладку браузера и в ярлык на рабочем столе.
//
// Инструмент разработчика, как и cmd/seed: в готовый сервер не входит и при
// обычной сборке не запускается. Всё, что он рисует, лежит в репозитории
// готовым — `go build` не требует ни его, ни внешних программ.
//
// Первый контур rasadix-light.svg задаёт силуэт сокола для всех размеров.
// На плашке используются цвета тёмной версии логотипа.
//
// Перерисовать всё после правки геометрии:
//
//	go run ./cmd/icongen
//	go run github.com/akavel/rsrc@v0.10.2 -ico cmd/rasadix/rasadix.ico -arch amd64 -o cmd/rasadix/rsrc_windows_amd64.syso
//	go run github.com/akavel/rsrc@v0.10.2 -ico cmd/rasadix/rasadix.ico -arch amd64 -o cmd/agent/rsrc_windows_amd64.syso
//
// Второй и третий шаги — единственное место, где нужна сеть, и нужны они
// только при перерисовке: .syso лежат в репозитории собранными.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
)

const (
	unit         = 256.0
	plaqueRadius = 56.0
	inset        = 24.0
	scale        = (unit - 2*inset) / unit
)

var (
	plaqueColor = color.NRGBA{R: 0x10, G: 0x26, B: 0x34, A: 0xff}
	markColor   = color.NRGBA{R: 0x70, G: 0xe2, B: 0xbd, A: 0xff}
)

type pt struct{ x, y float64 }

// markPath читает только первый контур. Следующий контур — надпись.
func markPath() string {
	raw, err := os.ReadFile("internal/web/static/rasadix-light.svg")
	if err != nil {
		panic(err)
	}
	var logo struct {
		Paths []struct {
			D string `xml:"d,attr"`
		} `xml:"path"`
	}
	if err := xml.Unmarshal(raw, &logo); err != nil {
		panic(err)
	}
	if len(logo.Paths) != 2 {
		panic("ожидались контуры знака и названия Rasadix")
	}
	return logo.Paths[0].D
}

// Поддерживаем только абсолютные команды из исходного знака.
// Квадратичные кривые разбиваем на отрезки для растровых граней ICO.
func outlines(path string) [][]pt {
	r := strings.NewReader(path)
	coord := func() float64 {
		var v float64
		if _, err := fmt.Fscan(r, &v); err != nil {
			panic(err)
		}
		return inset + scale*v
	}
	point := func() pt { return pt{coord(), coord()} }
	var polygons [][]pt
	var line []pt
	for r.Len() > 0 {
		op, _ := r.ReadByte()
		switch op {
		case 'M', 'L':
			line = append(line, point())
		case 'H':
			line = append(line, pt{coord(), line[len(line)-1].y})
		case 'Q':
			a, b, c := line[len(line)-1], point(), point()
			for i := 1; i <= 24; i++ {
				t := float64(i) / 24
				u := 1 - t
				line = append(line, pt{u*u*a.x + 2*t*u*b.x + t*t*c.x, u*u*a.y + 2*t*u*b.y + t*t*c.y})
			}
		case 'Z':
			polygons = append(polygons, line)
			line = nil
		default:
			panic(fmt.Sprintf("неизвестная команда SVG %q", op))
		}
	}
	if len(line) != 0 || len(polygons) == 0 {
		panic("незамкнутый или пустой контур")
	}
	return polygons
}

// ===== Растеризация =====

// render рисует значок стороной size пикселей.
//
// Сглаживания в стандартной библиотеке нет, поэтому считаем в лоб: каждый
// пиксель разбиваем на ss×ss проб и усредняем. Каждая проба либо целиком
// закрашена, либо целиком пуста, так что цвет — обычное среднее по закрашенным,
// а прозрачность — их доля.
func render(size int, polygons [][]pt) *image.NRGBA {
	const ss = 4 // проб на сторону пикселя

	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	n := float64(size * ss)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var covered, r, g, b float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					u := (float64(px*ss+sx) + 0.5) / n * unit
					v := (float64(py*ss+sy) + 0.5) / n * unit
					if !inRoundRect(u, v) {
						continue
					}
					c := plaqueColor
					for _, poly := range polygons {
						if inPolygon(poly, u, v) {
							c = markColor
							break
						}
					}
					covered++
					r, g, b = r+float64(c.R), g+float64(c.G), b+float64(c.B)
				}
			}
			if covered == 0 {
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: uint8(r/covered + 0.5),
				G: uint8(g/covered + 0.5),
				B: uint8(b/covered + 0.5),
				A: uint8(covered/(ss*ss)*255 + 0.5),
			})
		}
	}
	return img
}

// inRoundRect — точка внутри скруглённого квадрата плашки.
func inRoundRect(x, y float64) bool {
	if x < 0 || y < 0 || x > unit || y > unit {
		return false
	}
	// Ближайшая точка квадрата, сжатого на радиус: в прямых частях она лежит
	// на одной прямой с пробой и расстояние выходит нулевым, в углах — даёт
	// нужную окружность.
	cx := min(max(x, plaqueRadius), unit-plaqueRadius)
	cy := min(max(y, plaqueRadius), unit-plaqueRadius)
	dx, dy := x-cx, y-cy
	return dx*dx+dy*dy <= plaqueRadius*plaqueRadius
}

// inPolygon — проба внутри ломаной (число пересечений луча вправо).
func inPolygon(p []pt, x, y float64) bool {
	in := false
	for i, j := 0, len(p)-1; i < len(p); j, i = i, i+1 {
		if (p[i].y > y) == (p[j].y > y) {
			continue
		}
		xi := p[i].x + (y-p[i].y)*(p[j].x-p[i].x)/(p[j].y-p[i].y)
		if x < xi {
			in = !in
		}
	}
	return in
}

// ===== Формат .ico =====

type icoEntry struct {
	size int
	data []byte
}

// encodePNG — грань в PNG. Крупные грани значка .exe и все грани значка
// вкладки хранятся так: заливка ровная, и PNG ужимает её до сотен байт вместо
// десятков килобайт несжатого DIB.
func encodePNG(img *image.NRGBA) []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err) // кодирование картинки в память отказать не может
	}
	return buf.Bytes()
}

// encodeDIB — грань в том виде, в каком значки хранились всегда:
// BITMAPINFOHEADER, строки снизу вверх, BGRA.
//
// Мелкие грани значка .exe идут именно так. PNG внутри .ico понимает Windows
// Vista и новее, но отдельные пути «Проводника» и старые диалоги до сих пор
// разбирают только этот формат, а значок в них — первое, что видит человек.
func encodeDIB(img *image.NRGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	var buf bytes.Buffer
	put := func(v any) { _ = binary.Write(&buf, binary.LittleEndian, v) }

	put(uint32(40))   // biSize
	put(int32(w))     // biWidth
	put(int32(2 * h)) // biHeight — цвет и маска прозрачности подряд
	put(uint16(1))    // biPlanes
	put(uint16(32))   // biBitCount
	put(uint32(0))    // biCompression = BI_RGB
	put(uint32(0))    // biSizeImage
	put(int32(0))     // biXPelsPerMeter
	put(int32(0))     // biYPelsPerMeter
	put(uint32(0))    // biClrUsed
	put(uint32(0))    // biClrImportant

	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			buf.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	// Маска прозрачности. У 32-битной грани её роль исполняет альфа-канал, но
	// по формату маска обязана присутствовать: нули — «показывать всё».
	rowBytes := ((w + 31) / 32) * 4
	buf.Write(make([]byte, rowBytes*h))
	return buf.Bytes()
}

// writeICO собирает файл значка из готовых граней.
func writeICO(entries []icoEntry) []byte {
	var head, body bytes.Buffer
	offset := 6 + 16*len(entries)
	_ = binary.Write(&head, binary.LittleEndian, [3]uint16{0, 1, uint16(len(entries))})
	for _, e := range entries {
		// 256 в байт не помещается и записывается нулём — так задумано форматом
		dim := byte(e.size)
		_ = binary.Write(&head, binary.LittleEndian, struct {
			W, H, Colors, Reserved uint8
			Planes, Bits           uint16
			Size, Offset           uint32
		}{dim, dim, 0, 0, 1, 32, uint32(len(e.data)), uint32(offset)})
		body.Write(e.data)
		offset += len(e.data)
	}
	return append(head.Bytes(), body.Bytes()...)
}

// ===== Вывод =====

// appIcon — значок для .exe и ярлыка.
//
// Граней много, потому что Windows берёт ближайшую, а не масштабирует красиво:
// 16 в панели задач, 32 в списке «Проводника», 48 на рабочем столе, 256 в
// режиме крупных значков, остальные — под масштабирование экрана (125%, 150%,
// 200%).
func appIcon(polygons [][]pt) []byte {
	var out []icoEntry
	for _, s := range []int{16, 20, 24, 32, 40, 48} {
		out = append(out, icoEntry{size: s, data: encodeDIB(render(s, polygons))})
	}
	for _, s := range []int{64, 96, 128, 256} {
		out = append(out, icoEntry{size: s, data: encodePNG(render(s, polygons))})
	}
	return writeICO(out)
}

// webIcon — запасной значок вкладки для браузеров, которые не берут SVG.
// Три грани и все в PNG: файл уходит по сети, и весить он должен килобайт,
// а не тридцать.
func webIcon(polygons [][]pt) []byte {
	var out []icoEntry
	for _, s := range []int{16, 32, 48} {
		out = append(out, icoEntry{size: s, data: encodePNG(render(s, polygons))})
	}
	return writeICO(out)
}

func webSVG(path string) []byte {
	return []byte(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect width="256" height="256" rx="%g" fill="#%02x%02x%02x"/>
  <path transform="translate(%g %g) scale(%g)" fill="#%02x%02x%02x" d="%s"/>
</svg>
`, plaqueRadius, plaqueColor.R, plaqueColor.G, plaqueColor.B, inset, inset, scale, markColor.R, markColor.G, markColor.B, path))
}

func main() {
	// Запуск только из корня репозитория: иначе файлы разъедутся по случайным
	// каталогам, и найти их будет труднее, чем перерисовать заново.
	if _, err := os.Stat("go.mod"); err != nil {
		fmt.Println("ОШИБКА: запускать из корня репозитория (рядом с go.mod)")
		os.Exit(1)
	}

	pngDir := flag.String("png-dir", "", "дополнительно сохранить PNG для трея и ярлыков")
	flag.Parse()
	path := markPath()
	polygons := outlines(path)
	if *pngDir != "" {
		if err := os.MkdirAll(*pngDir, 0755); err != nil {
			panic(err)
		}
		for _, size := range []int{16, 20, 24, 32, 40, 48, 64, 96, 128, 256, 512} {
			name := filepath.Join(*pngDir, fmt.Sprintf("Rasadix-%d.png", size))
			if err := os.WriteFile(name, encodePNG(render(size, polygons)), 0644); err != nil {
				panic(err)
			}
		}
	}
	files := []struct {
		path string
		data []byte
	}{
		{filepath.Join("cmd", "rasadix", "rasadix.ico"), appIcon(polygons)},
		{filepath.Join("internal", "web", "static", "favicon.ico"), webIcon(polygons)},
		{filepath.Join("internal", "web", "static", "favicon.svg"), webSVG(path)},
	}
	for _, f := range files {
		if err := os.WriteFile(f.path, f.data, 0o644); err != nil {
			fmt.Println("ОШИБКА:", err)
			os.Exit(1)
		}
		fmt.Printf("  %-40s %7d Б\n", f.path, len(f.data))
	}
	fmt.Println()
	fmt.Println("Значок внутри .exe пересобирается отдельно — см. комментарий в cmd/icongen/main.go.")
}
