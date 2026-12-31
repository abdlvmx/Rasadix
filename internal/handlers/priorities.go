//go:build !standard

package handlers

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"rasadix/internal/securityevents"
	"strconv"
	"time"
)

func priorityData(ctx context.Context, client *http.Client) (*securityevents.Priorities, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	get := func(url string) (io.ReadCloser, error) {
		req, err := integrationRequest(ctx, "GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		response, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != 200 {
			response.Body.Close()
			return nil, securityevents.ErrInvalid
		}
		return response.Body, nil
	}
	r, err := get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
	if err != nil {
		return nil, err
	}
	raw, err := readLimited(r, 20<<20)
	r.Close()
	if err != nil {
		return nil, err
	}
	var catalog struct{ Vulnerabilities []struct{ CveID string } }
	if json.Unmarshal(raw, &catalog) != nil || len(catalog.Vulnerabilities) == 0 {
		return nil, securityevents.ErrInvalid
	}
	p := &securityevents.Priorities{KEV: map[string]bool{}, EPSS: map[string]float64{}}
	for _, v := range catalog.Vulnerabilities {
		if !advisoryID.MatchString(v.CveID) {
			return nil, securityevents.ErrInvalid
		}
		p.KEV[v.CveID] = true
	}
	input, err := get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
	if err != nil {
		return nil, err
	}
	defer input.Close()
	gz, err := gzip.NewReader(io.LimitReader(input, 64<<20))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: 128 << 20}
	reader := csv.NewReader(limited)
	reader.Comment = '#'
	header, err := reader.Read()
	if err != nil || len(header) < 2 || header[0] != "cve" || header[1] != "epss" {
		return nil, securityevents.ErrInvalid
	}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		odds, e := strconv.ParseFloat(row[1], 64)
		if e != nil || math.IsNaN(odds) || odds < 0 || odds > 1 || !advisoryID.MatchString(row[0]) {
			return nil, securityevents.ErrInvalid
		}
		p.EPSS[row[0]] = odds
	}
	if limited.N == 0 || len(p.EPSS) == 0 {
		return nil, securityevents.ErrInvalid
	}
	p.Stamp = time.Now().UTC().Format("2006-01-02 15:04")
	return p, nil
}
func (a *App) trackFleet(ctx context.Context) error {
	var after int64
	for {
		rows, err := a.DB.QueryContext(ctx, `SELECT DISTINCT device_id,name,version FROM software WHERE device_id IN (SELECT DISTINCT device_id FROM software WHERE device_id>? AND name<>'' AND version<>'' ORDER BY device_id LIMIT 25) AND name<>'' AND version<>'' ORDER BY device_id`, after)
		if err != nil {
			return err
		}
		products := map[int64][][2]string{}
		for rows.Next() {
			var id int64
			var p [2]string
			if err = rows.Scan(&id, &p[0], &p[1]); err != nil {
				rows.Close()
				return err
			}
			products[id] = append(products[id], p)
			after = id
		}
		err = rows.Err()
		rows.Close()
		if err != nil || len(products) == 0 {
			return err
		}
		mirror := mirrorEnabled()
		for id, list := range products {
			hits, err := a.Events.DeviceCatalog(ctx, id, list, mirror)
			if err != nil {
				return err
			}
			if err = a.Events.TrackPatches(ctx, id, list, hits); err != nil {
				return err
			}
		}
	}
}
