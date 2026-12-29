//go:build !standard

package securityevents

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxFrame = 16384

type SyslogInput struct {
	Transport string            `json:"transport"`
	Listen    string            `json:"listen"`
	Peers     map[string]string `json:"peers"`
	Cert      string            `json:"cert"`
	KeyFile   string            `json:"key_file"`
	ClientCA  string            `json:"client_ca"`
}

func (s *Store) StartSyslog(path string) (func(), error) {
	var stops []func()
	stop := func() {
		for _, f := range stops {
			f()
		}
	}
	if path == "" {
		return stop, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var inputs []SyslogInput
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&inputs) != nil || dec.Decode(new(any)) != io.EOF || len(inputs) == 0 || len(inputs) > 16 {
		return nil, fmt.Errorf("invalid syslog configuration")
	}
	for i, c := range inputs {
		addr, closeInput, err := s.listenSyslog(c)
		if err != nil {
			stop()
			return nil, fmt.Errorf("syslog input %d: %w", i+1, err)
		}
		stops = append(stops, closeInput)
		log.Printf("Syslog %s %s", c.Transport, addr)
	}
	return stop, nil
}

func (s *Store) listenSyslog(c SyslogInput) (string, func(), error) {
	if _, err := netip.ParseAddrPort(c.Listen); err != nil || len(c.Peers) == 0 {
		return "", nil, ErrInvalid
	}
	for host, key := range c.Peers {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Unmap().String() != host || len(key) != 64 || !validHexID(key[:32]) || !validHexID(key[32:]) {
			return "", nil, ErrInvalid
		}
	}
	var ln net.Listener
	var udp *net.UDPConn
	var addr string
	var secure *tls.Config
	if c.Transport == "tls" {
		pair, err := tls.LoadX509KeyPair(c.Cert, c.KeyFile)
		if err != nil {
			return "", nil, err
		}
		secure = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
		if c.ClientCA != "" {
			pem, err := os.ReadFile(c.ClientCA)
			pool := x509.NewCertPool()
			if err != nil || !pool.AppendCertsFromPEM(pem) {
				return "", nil, fmt.Errorf("invalid syslog client CA")
			}
			secure.ClientCAs = pool
			secure.ClientAuth = tls.RequireAndVerifyClientCert
		}
	} else if c.Cert != "" || c.KeyFile != "" || c.ClientCA != "" {
		return "", nil, ErrInvalid
	}
	var err error
	switch c.Transport {
	case "udp":
		ap, _ := netip.ParseAddrPort(c.Listen)
		udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			return "", nil, err
		}
		addr = udp.LocalAddr().String()
	case "tcp", "tls":
		ln, err = net.Listen("tcp", c.Listen)
		if err != nil {
			return "", nil, err
		}
		addr = ln.Addr().String()
	default:
		return "", nil, ErrInvalid
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var drops atomic.Uint64
	reject := func() {
		if n := drops.Add(1); n == 1 || n%1000 == 0 {
			log.Printf("Syslog %s %s: отклонено сообщений или соединений %d", c.Transport, addr, n)
		}
	}
	save := func(key string, b []byte) {
		event, err := parseSyslog(string(b))
		if err == nil {
			_, err = s.AcceptExternal(ctx, key, event)
		}
		if err != nil {
			reject()
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if udp != nil {
			buf := make([]byte, maxFrame+1)
			for {
				n, remote, err := udp.ReadFromUDPAddrPort(buf)
				if err != nil {
					if ctx.Err() == nil {
						reject()
					}
					return
				}
				key := c.Peers[remote.Addr().Unmap().String()]
				if n > maxFrame || key == "" {
					reject()
					continue
				}
				save(key, buf[:n])
			}
		}
		slots := make(chan struct{}, 32)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil {
					reject()
				}
				return
			}
			key := c.Peers[conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()]
			if key == "" || len(slots) == cap(slots) {
				conn.Close()
				reject()
				continue
			}
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				unhook := context.AfterFunc(ctx, func() { conn.Close() })
				defer unhook()
				var stream net.Conn = conn
				if secure != nil {
					stream = tls.Server(conn, secure)
				}
				reader := bufio.NewReaderSize(stream, maxFrame+2)
				for {
					conn.SetDeadline(time.Now().Add(2 * time.Minute))
					frame, err := readSyslogFrame(reader)
					if err != nil {
						if err != io.EOF && ctx.Err() == nil {
							reject()
						}
						return
					}
					save(key, frame)
				}
			}()
		}
	}()
	return addr, func() {
		cancel()
		if udp != nil {
			udp.Close()
		} else {
			ln.Close()
		}
		wg.Wait()
	}, nil
}

// RFC 6587 octet counting, or one LF/CRLF terminated message.
func readSyslogFrame(r *bufio.Reader) ([]byte, error) {
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] >= '1' && first[0] <= '9' {
		n := 0
		for {
			b, err := r.ReadByte()
			if err != nil {
				return nil, io.ErrUnexpectedEOF
			}
			if b == ' ' {
				break
			}
			if b < '0' || b > '9' {
				return nil, ErrInvalid
			}
			n = n*10 + int(b-'0')
			if n > maxFrame {
				return nil, ErrInvalid
			}
		}
		frame := make([]byte, n)
		_, err = io.ReadFull(r, frame)
		return frame, err
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		if len(line) > 0 {
			return nil, ErrInvalid
		}
		return nil, err
	}
	line = bytes.TrimSuffix(line[:len(line)-1], []byte{'\r'})
	if len(line) > maxFrame {
		return nil, ErrInvalid
	}
	return line, nil
}

var legacyHeader = regexp.MustCompile(`^[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} \S+ (.+)$`)
var structuredHeader = regexp.MustCompile(`^1 \S+ \S+ (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (.*))?$`)
var cefExtension = regexp.MustCompile(`(?:^| )(src|dst|spt|dpt|act|proto|outcome)=([^ \t]+)`)

func parseSyslog(raw string) (ExternalEvent, error) {
	e := ExternalEvent{Format: "syslog", Type: "syslog", Severity: "info"}
	raw = strings.TrimRight(raw, "\r\n")
	if len(raw) > maxFrame || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return e, ErrInvalid
	}
	if strings.HasPrefix(raw, "<") {
		pri, rest, ok := strings.Cut(raw[1:], ">")
		n, err := strconv.Atoi(pri)
		if !ok || err != nil || n < 0 || n > 191 || strconv.Itoa(n) != pri {
			return e, ErrInvalid
		}
		e.Severity = []string{"critical", "critical", "critical", "high", "medium", "low", "info", "info"}[n%8]
		if m := structuredHeader.FindStringSubmatch(rest); m != nil {
			parts := strings.SplitN(rest, " ", 5)
			if parts[1] != "-" {
				e.Timestamp = parts[1]
			}
			if parts[2] != "-" {
				e.Host = parts[2]
			}
			if m[1] != "-" {
				e.Product = m[1]
				e.Type = "syslog/" + m[1]
			}
			raw = m[2]
		} else if m := legacyHeader.FindStringSubmatch(rest); m != nil {
			e.Host = strings.Fields(rest)[3]
			raw = m[1]
			if tag, msg, ok := strings.Cut(raw, ": "); ok && !strings.Contains(tag, " ") && !strings.HasPrefix(tag, "CEF:") {
				e.Product = tag
				e.Type = "syslog/" + tag
				raw = msg
			}
		} else {
			raw = rest
		}
	} else if !strings.HasPrefix(raw, "CEF:") {
		return e, ErrInvalid
	}
	raw = strings.TrimPrefix(raw, "\ufeff")
	if strings.HasPrefix(raw, "CEF:") {
		if err := parseCEF(raw, &e); err != nil {
			return e, err
		}
	} else {
		e.extract(raw, false)
		e.Message = raw
	}
	if strings.TrimSpace(e.Message) == "" {
		return e, ErrInvalid
	}
	if len(e.Message) > 1024 {
		e.Message = e.Message[:1021]
		for !utf8.ValidString(e.Message) {
			e.Message = e.Message[:len(e.Message)-1]
		}
		e.Message += "…"
	}
	id, err := randomGeneration()
	e.ID = id
	return e, err
}

func parseCEF(raw string, e *ExternalEvent) error {
	var fields []string
	var field strings.Builder
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
			if i >= len(raw) {
				return ErrInvalid
			}
			field.WriteByte(raw[i])
		case '|':
			fields = append(fields, field.String())
			field.Reset()
			if len(fields) == 7 {
				if fields[0] != "CEF:0" && fields[0] != "CEF:1" {
					return ErrInvalid
				}
				for _, v := range fields[1:] {
					if strings.TrimSpace(v) == "" {
						return ErrInvalid
					}
				}
				e.Type = "CEF/" + fields[1] + "/" + fields[2] + "/" + fields[4]
				switch strings.ToLower(fields[6]) {
				case "0", "unknown", "info":
					e.Severity = "info"
				case "1", "2", "3", "low":
					e.Severity = "low"
				case "4", "5", "6", "medium":
					e.Severity = "medium"
				case "7", "8", "high":
					e.Severity = "high"
				case "9", "10", "very-high", "critical":
					e.Severity = "critical"
				default:
					return ErrInvalid
				}
				e.Format = "cef"
				e.Vendor, e.Product = fields[1], fields[2]
				e.extract(raw[i+1:], true)
				e.Message = fields[5]
				for _, m := range cefExtension.FindAllStringSubmatch(raw[i+1:], 12) {
					e.Message += " " + m[1] + "=" + m[2]
				}
				return nil
			}
		default:
			field.WriteByte(raw[i])
		}
	}
	return ErrInvalid
}
