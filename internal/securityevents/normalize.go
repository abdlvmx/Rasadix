//go:build !standard

package securityevents

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// EventFields is the common vocabulary for external inputs. Missing values
// stay empty. Receipt time and source identity always come from the server.
type EventFields struct {
	Timestamp  string `json:"timestamp,omitempty"`
	Host       string `json:"host,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Product    string `json:"product,omitempty"`
	Category   string `json:"category,omitempty"`
	Action     string `json:"action,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	User       string `json:"user,omitempty"`
	TargetUser string `json:"target_user,omitempty"`
	SrcIP      string `json:"src_ip,omitempty"`
	DstIP      string `json:"dst_ip,omitempty"`
	SrcPort    int    `json:"src_port,omitempty"`
	DstPort    int    `json:"dst_port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

func (f *EventFields) normalize(strict bool) error {
	for _, p := range []*string{&f.Host, &f.Vendor, &f.Product, &f.Category, &f.Action, &f.Outcome, &f.User, &f.TargetUser, &f.Protocol} {
		*p = strings.TrimSpace(*p)
		if !boundedText(*p, 256, false) {
			if strict {
				return ErrInvalid
			}
			*p = ""
		}
	}
	for _, p := range []*string{&f.SrcIP, &f.DstIP} {
		if *p == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(*p))
		if err != nil || ip.Zone() != "" {
			if strict {
				return ErrInvalid
			}
			*p = ""
		} else {
			*p = ip.Unmap().String()
		}
	}
	for _, p := range []*int{&f.SrcPort, &f.DstPort} {
		if *p < 0 || *p > 65535 {
			if strict {
				return ErrInvalid
			}
			*p = 0
		}
	}
	if f.Timestamp != "" {
		stamp, err := time.Parse(time.RFC3339Nano, f.Timestamp)
		if err != nil {
			if strict {
				return ErrInvalid
			}
			f.Timestamp = ""
		} else {
			f.Timestamp = stamp.UTC().Format(time.RFC3339Nano)
		}
	}
	f.Host = strings.ToLower(f.Host)
	f.Protocol = strings.ToLower(f.Protocol)
	f.Category = strings.ToLower(f.Category)
	f.Action = strings.ToLower(f.Action)
	switch f.Action {
	case "deny", "denied", "blocked", "reject", "rejected":
		f.Action = "block"
	case "allowed", "accept", "accepted", "permit", "permitted":
		f.Action = "allow"
	case "logon", "sign-in":
		f.Action = "login"
	}
	f.Outcome = strings.ToLower(f.Outcome)
	switch f.Outcome {
	case "ok", "succeeded", "successful":
		f.Outcome = "success"
	case "failed", "fail", "error":
		f.Outcome = "failure"
	}
	return nil
}

// Only project known keys. Never copy the full CEF extension.
var fieldStart = regexp.MustCompile(`(?:^|[ \t]+)([a-zA-Z][a-zA-Z0-9_.-]*)=`)
var unescapeCEF = strings.NewReplacer(`\\`, `\`, `\=`, "=", `\n`, " ", `\r`, " ")

func (f *EventFields) extract(text string, cef bool) {
	matches := fieldStart.FindAllStringSubmatchIndex(text, -1)
	for i, m := range matches {
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		v := strings.TrimSpace(text[m[1]:end])
		if cef {
			v = unescapeCEF.Replace(v)
		} else if strings.ContainsAny(v, " \t") {
			continue
		}
		v = strings.Trim(v, `"`)
		switch strings.ToLower(text[m[2]:m[3]]) {
		case "src", "src_ip", "srcip":
			f.SrcIP = v
		case "dst", "dst_ip", "dstip":
			f.DstIP = v
		case "spt", "src_port":
			f.SrcPort, _ = strconv.Atoi(v)
		case "dpt", "dst_port":
			f.DstPort, _ = strconv.Atoi(v)
		case "proto", "protocol":
			f.Protocol = v
		case "suser", "user":
			f.User = v
		case "duser", "target_user":
			f.TargetUser = v
		case "act", "action":
			f.Action = v
		case "result", "outcome":
			f.Outcome = v
		case "cat", "category":
			f.Category = v
		case "dvchost", "host":
			if f.Host == "" {
				f.Host = v
			}
		case "rt":
			if cef && len(v) == 13 {
				if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
					f.Timestamp = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
				}
			}
		}
	}
}
