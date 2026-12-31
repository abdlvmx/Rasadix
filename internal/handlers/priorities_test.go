//go:build !standard

package handlers

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"testing"
)

func TestPrioritySources(t *testing.T) {
	client := &http.Client{Transport: automationTransport(func(r *http.Request) (*http.Response, error) {
		var buf bytes.Buffer
		switch r.URL.Host {
		case "www.cisa.gov":
			buf.WriteString(`{"vulnerabilities":[{"cveID":"CVE-2000-0000"}]}`)
		case "epss.empiricalsecurity.com":
			w := gzip.NewWriter(&buf)
			w.Write([]byte("#model_version:test\ncve,epss,percentile\nCVE-2000-0000,0.5,0.9\n"))
			w.Close()
		default:
			t.Fatal("unexpected recipient")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(&buf)}, nil
	})}
	p, e := priorityData(t.Context(), client)
	if e != nil || !p.KEV["CVE-2000-0000"] || p.EPSS["CVE-2000-0000"] != 0.5 {
		t.Fatal(e)
	}
}
