package handlers

import (
	"bytes"
	"encoding/binary"
	"io"
)

// The multipart request, including its envelope, has the same upper bound.
const packageUploadLimit = 1 << 30

// Inspect the uploaded bytes without trusting the MIME type or moving the
// multipart file's cursor. These checks do not authenticate the publisher.
func validPackageFormat(file io.ReaderAt, size int64, kind string) bool {
	if size <= 0 || size > packageUploadLimit {
		return false
	}
	switch kind {
	case "exe":
		var dos [64]byte
		if _, err := file.ReadAt(dos[:], 0); err != nil || string(dos[:2]) != "MZ" {
			return false
		}
		offset := int64(binary.LittleEndian.Uint32(dos[60:]))
		var pe [26]byte
		if offset < 64 || offset > size-26 {
			return false
		}
		if _, err := file.ReadAt(pe[:], offset); err != nil || string(pe[:4]) != "PE\x00\x00" {
			return false
		}
		sections := int64(binary.LittleEndian.Uint16(pe[6:]))
		optional := int64(binary.LittleEndian.Uint16(pe[20:]))
		flags := binary.LittleEndian.Uint16(pe[22:])
		magic := binary.LittleEndian.Uint16(pe[24:])
		// Executable image, not a DLL. Bound the complete section table.
		return flags&0x2002 == 2 && sections > 0 && offset+24+optional+40*sections <= size &&
			((magic == 0x10b && optional >= 96) || (magic == 0x20b && optional >= 112))
	case "msi":
		var header [512]byte
		if _, err := file.ReadAt(header[:], 0); err != nil || string(header[:8]) != "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" {
			return false
		}
		// CFB v3/v4. Other compound documents share this signature, so
		// also check the Windows Installer database class on the root entry.
		version := binary.LittleEndian.Uint16(header[26:])
		shift := binary.LittleEndian.Uint16(header[30:])
		if binary.LittleEndian.Uint16(header[28:]) != 0xfffe ||
			!((version == 3 && shift == 9) || (version == 4 && shift == 12)) {
			return false
		}
		sector := int64(binary.LittleEndian.Uint32(header[48:]))
		offset := (sector + 1) << shift
		var root [128]byte
		if offset > size-128 {
			return false
		}
		_, err := file.ReadAt(root[:], offset)
		return err == nil && root[66] == 5 && string(root[80:96]) == "\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
	case "script":
		return packageScriptText(io.NewSectionReader(file, 0, size))
	}
	return false
}

// Preserve OEM/ANSI batch files and UTF-8. UTF-16 PowerShell scripts use a BOM.
// Check the entire stream in bounded chunks, including the final partial block.
func packageScriptText(r io.Reader) bool {
	var buf [32 << 10]byte
	var order binary.ByteOrder
	first, content := true, false
	for {
		n, err := io.ReadFull(r, buf[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return false
		}
		b := buf[:n]
		if first {
			first = false
			switch {
			case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
				order, b = binary.LittleEndian, b[2:]
			case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
				order, b = binary.BigEndian, b[2:]
			default:
				b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
			}
		}
		for len(b) > 0 {
			var c uint16
			if order != nil {
				if len(b) < 2 {
					return false
				}
				c, b = order.Uint16(b), b[2:]
			} else {
				c, b = uint16(b[0]), b[1:]
			}
			switch c {
			case '\t', '\r', '\n', ' ':
			default:
				if c < 32 || c == 127 {
					return false
				}
				content = true
			}
		}
		if err != nil {
			return content
		}
	}
}
