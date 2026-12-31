//go:build !standard

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"rasadix/internal/auth"
	"rasadix/internal/config"
	"rasadix/internal/securityevents"
)

type connectors struct {
	Priorities                                         bool
	Mirror                                             bool
	Webhook, WebhookToken, Feed                        string
	Model, Port, Watch, NVDKey                         string
	JiraSite, JiraEmail, Project, IssueType, JiraToken string
	Bot, Chat                                          string
}

var integrationsMu sync.Mutex
var jiraSite = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$`)
var projectName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,39}$`)
var botKey = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

func integrationPath() string { return filepath.Join(config.DataDir(), "siem-connectors.json") }

const sealedConnectors = config.ConnectorHeader

func connectorKey() string { return filepath.Join(config.DataDir(), "siem-connectors.key") }
func loadConnectors() (connectors, error) {
	c := connectors{Port: "8081", Model: os.Getenv(modelEnv)}
	data, err := config.ReadConnectorData(config.DataDir())
	if err != nil {
		return connectors{}, err
	}
	if data == nil {
		return c, nil
	}
	if json.Unmarshal(data, &c) != nil || !validModelPort(c.Port) {
		return connectors{}, securityevents.ErrInvalid
	}
	return c, nil
}
func validModelPort(port string) bool { return port == "8081" || port == "11434" || port == "1234" }
func (c connectors) JiraReady() bool {
	return jiraSite.MatchString(c.JiraSite) && c.JiraToken != "" && c.JiraEmail != "" && projectName.MatchString(c.Project) && c.IssueType != ""
}
func (c connectors) TelegramReady() bool { return botKey.MatchString(c.Bot) && c.Chat != "" }

func (a *App) saveConnectors(r *http.Request) error {
	integrationsMu.Lock()
	defer integrationsMu.Unlock()
	c, err := loadConnectors()
	if err != nil {
		return err
	}
	field := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	section := field("section")
	clear := field("clear") == "yes"
	switch section {
	case "priorities":
		c.Priorities = field("enabled") == "yes"
	case "mirror":
		switch field("mode") {
		case "enable":
			c.Mirror = true
		case "disable":
			c.Mirror = false
		default:
			return securityevents.ErrInvalid
		}
	case "hook", "feed":
		endpoint := field("endpoint")
		if !clear {
			req, e := integrationRequest(r.Context(), "GET", endpoint, nil)
			if e != nil || len(endpoint) > 4096 || req.URL.Port() != "" && req.URL.Port() != "443" {
				return securityevents.ErrInvalid
			}
		} else {
			endpoint = ""
		}
		if section == "hook" {
			state, e := a.Events.Automation(r.Context())
			if e != nil {
				return e
			}
			if state.Webhook != "off" || os.Getenv(hookEnv) != "" {
				return securityevents.ErrFindingConflict
			}
			c.Webhook = endpoint
			c.WebhookToken = field("token")
			if clear {
				c.WebhookToken = ""
			}
		} else {
			if os.Getenv(feedEnv) != "" {
				return securityevents.ErrFindingConflict
			}
			c.Feed = endpoint
		}
	case "model":
		c.Model = field("model")
		c.Port = field("port")
		if clear {
			c.Model = ""
		}
		if !validModelPort(c.Port) || len(c.Model) > 160 || strings.ContainsAny(c.Model, "\r\n") {
			return securityevents.ErrInvalid
		}
	case "nvd":
		ids := strings.Fields(strings.ReplaceAll(strings.ToUpper(field("watch")), ",", " "))
		if len(ids) > 100 {
			return securityevents.ErrInvalid
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !advisoryID.MatchString(id) || seen[id] {
				return securityevents.ErrInvalid
			}
			seen[id] = true
		}
		c.Watch = strings.Join(ids, ",")
		if field("key") != "" {
			c.NVDKey = field("key")
		}
		if clear {
			c.Watch = ""
			c.NVDKey = ""
		}
		if len(c.NVDKey) > 200 {
			return securityevents.ErrInvalid
		}
	case "jira", "telegram":
		status, e := a.Events.Automation(r.Context())
		if e != nil {
			return e
		}
		if section == "jira" {
			if status.Jira != "off" {
				return securityevents.ErrFindingConflict
			}
			if !clear && field("token") == "" && c.JiraSite != strings.ToLower(field("site")) {
				return securityevents.ErrInvalid
			}
			c.JiraSite = strings.ToLower(field("site"))
			c.JiraEmail = field("email")
			c.Project = strings.ToUpper(field("project"))
			c.IssueType = field("type")
			if field("token") != "" {
				c.JiraToken = field("token")
			}
			if clear {
				c.JiraSite = ""
				c.JiraEmail = ""
				c.Project = ""
				c.IssueType = ""
				c.JiraToken = ""
			} else if !c.JiraReady() || len(c.JiraToken) > 4096 || len(c.JiraEmail) > 254 || strings.Contains(c.JiraEmail, ":") || len(c.IssueType) > 100 {
				return securityevents.ErrInvalid
			}
		} else {
			if status.Telegram != "off" {
				return securityevents.ErrFindingConflict
			}
			c.Chat = field("chat")
			if field("bot") != "" {
				c.Bot = field("bot")
			}
			chat, e := strconv.ParseInt(c.Chat, 10, 64)
			if clear {
				c.Chat = ""
				c.Bot = ""
			} else if !c.TelegramReady() || len(c.Bot) > 256 || e != nil || chat == 0 {
				return securityevents.ErrInvalid
			}
		}
	default:
		return securityevents.ErrInvalid
	}
	return writeConnectors(c)
}

func migrateConnectors() error {
	integrationsMu.Lock()
	defer integrationsMu.Unlock()
	data, err := os.ReadFile(integrationPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	c, err := loadConnectors()
	if err != nil || bytes.HasPrefix(data, []byte(sealedConnectors)) {
		return err
	}
	return writeConnectors(c)
}
func writeConnectors(c connectors) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	box, err := auth.ConnectorCipher(connectorKey(), true)
	if err != nil {
		return err
	}
	data = box.Seal([]byte(sealedConnectors), nil, data, []byte(sealedConnectors))
	tmp, err := os.CreateTemp(config.DataDir(), ".siem-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), integrationPath())
}

func sendDirect(ctx context.Context, client *http.Client, c connectors, d securityevents.Delivery) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	text := fmt.Sprintf("Rasadix · INC-%d · %s · /events/cases?id=%d", d.ID, d.Severity, d.ID)
	var endpoint string
	var payload any
	switch d.Action {
	case "jira":
		if !c.JiraReady() {
			return securityevents.ErrInvalid
		}
		endpoint = "https://" + c.JiraSite + "/rest/api/3/issue"
		payload = map[string]any{"fields": map[string]any{"project": map[string]string{"key": c.Project}, "issuetype": map[string]string{"name": c.IssueType}, "summary": text, "labels": []string{"rasadix-" + d.Token}}}
	case "telegram":
		if !c.TelegramReady() {
			return securityevents.ErrInvalid
		}
		endpoint = "https://api.telegram.org/bot" + c.Bot + "/sendMessage"
		payload = map[string]any{"chat_id": c.Chat, "text": text, "protect_content": true}
	default:
		return securityevents.ErrInvalid
	}
	data, _ := json.Marshal(payload)
	req, err := integrationRequest(ctx, "POST", endpoint, bytes.NewReader(data))
	if err != nil {
		return securityevents.ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	if d.Action == "jira" {
		req.SetBasicAuth(c.JiraEmail, c.JiraToken)
	}
	res, err := client.Do(req)
	if err != nil {
		return securityevents.ErrInvalid
	}
	defer res.Body.Close()
	var reply struct {
		OK  bool
		Key string
	}
	b, err := readLimited(res.Body, 128<<10)
	if err == nil && json.Unmarshal(b, &reply) == nil && ((d.Action == "jira" && res.StatusCode == 201 && reply.Key != "") || (d.Action == "telegram" && res.StatusCode == 200 && reply.OK)) {
		return nil
	}
	return securityevents.ErrInvalid
}

func fetchNVD(ctx context.Context, client *http.Client, c connectors) ([]securityevents.Bulletin, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := integrationRequest(ctx, "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds="+url.QueryEscape(c.Watch), nil)
	if err != nil {
		return nil, err
	}
	if c.NVDKey != "" {
		req.Header.Set("apiKey", c.NVDKey)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, securityevents.ErrInvalid
	}
	raw, err := readLimited(res.Body, 24<<20)
	if err != nil {
		return nil, err
	}
	var page struct {
		TotalResults    int
		Vulnerabilities []struct {
			CVE struct {
				ID, VulnStatus string
				Descriptions   []struct{ Lang, Value string }
				Metrics        map[string][]struct {
					Type     string
					CVSSData struct{ BaseScore *float64 }
				}
			}
		}
	}
	if json.Unmarshal(raw, &page) != nil || page.TotalResults != len(page.Vulnerabilities) {
		return nil, securityevents.ErrInvalid
	}
	var out []securityevents.Bulletin
	for _, item := range page.Vulnerabilities {
		v := item.CVE
		if !advisoryID.MatchString(v.ID) || !strings.Contains(","+c.Watch+",", ","+v.ID+",") {
			return nil, securityevents.ErrInvalid
		}
		b := securityevents.Bulletin{ID: v.ID, Status: v.VulnStatus}
		for _, desc := range v.Descriptions {
			if desc.Lang == "en" {
				b.Description = desc.Value
				break
			}
		}
		for _, version := range []string{"V40", "V31", "V30", "V2"} {
			for _, m := range v.Metrics["cvssMetric"+version] {
				if m.CVSSData.BaseScore != nil && (m.Type == "Primary" || b.Score == "") {
					b.Score = fmt.Sprintf("%.1f", *m.CVSSData.BaseScore)
				}
			}
			if b.Score != "" {
				break
			}
		}
		out = append(out, b)
	}
	return out, nil
}

// UI-defined endpoints may only use public HTTPS. Pin the validated address
// for this connection instead of performing a second DNS lookup.
var publicConnectorClient = &http.Client{CheckRedirect: automationClient.CheckRedirect, Transport: &http.Transport{IdleConnTimeout: time.Minute, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, securityevents.ErrInvalid
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("0.0.0.0/8").Contains(ip) {
			continue
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	return nil, securityevents.ErrInvalid
}}}
