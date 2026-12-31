package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
)

// Write text as inline strings, never as spreadsheet expressions.
func sheetRow(w io.Writer, cells ...any) {
	fmt.Fprint(w, "<row>")
	for _, cell := range cells {
		if s, ok := cell.(string); ok {
			fmt.Fprint(w, `<c t="inlineStr"><is><t>`)
			xml.EscapeText(w, []byte(s))
			fmt.Fprint(w, "</t></is></c>")
		} else {
			fmt.Fprintf(w, "<c><v>%v</v></c>", cell)
		}
	}
	fmt.Fprint(w, "</row>")
}

func reportWorkbook(d *reportData) ([]byte, error) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	const rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	const ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	files := map[string]string{
		"[Content_Types].xml":        `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`,
		"_rels/.rels":                `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="` + rel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml":            `<workbook xmlns="` + ns + `" xmlns:r="` + rel + `"><sheets><sheet name="Устройства" sheetId="1" r:id="r1"/><sheet name="Изменения" sheetId="2" r:id="r2"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="` + rel + `/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="r2" Type="` + rel + `/worksheet" Target="worksheets/sheet2.xml"/></Relationships>`,
	}
	for path, body := range files {
		w, err := z.Create(path)
		if err != nil {
			return nil, err
		}
		if _, err = io.WriteString(w, body); err != nil {
			return nil, err
		}
	}
	for i := 1; i <= 2; i++ {
		w, err := z.Create(fmt.Sprintf("xl/worksheets/sheet%d.xml", i))
		if err != nil {
			return nil, err
		}
		fmt.Fprint(w, `<worksheet xmlns="`+ns+`"><cols><col min="1" max="1" width="32" customWidth="1"/><col min="2" max="7" width="22" customWidth="1"/></cols><sheetData>`)
		if i == 1 {
			sheetRow(w, "Устройство", "IP", "Состояние", "CPU, %", "ОЗУ, %", "Диск, %", fmt.Sprintf("Изменения, %d дн.", d.Days))
			for _, r := range d.Devices {
				sheetRow(w, r.Name, r.IP, r.Status, r.CPU, r.RAM, r.Disk, r.Changes)
			}
		} else {
			sheetRow(w, "Дата", "Изменения")
			for _, day := range d.Timeline {
				sheetRow(w, day.Date, day.Count)
			}
			sheetRow(w, "За период", d.Changes)
			sheetRow(w, "Предыдущий период", d.Previous)
			sheetRow(w, "Сформировано", d.Generated)
		}
		fmt.Fprint(w, "</sheetData></worksheet>")
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
