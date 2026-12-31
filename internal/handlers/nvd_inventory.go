//go:build !standard

package handlers

import (
	"net/http"
	"rasadix/internal/securityevents"
	"sort"
	"strings"
)

type inventoryResult struct {
	Preview                            []securityevents.PatchMatch
	ID                                 int64
	Host                               string
	Versions, Active, Review, Excluded int
	Urgent                             int
	Highest                            float64
	First                              string
	software                           [][2]string
}

func mirrorEnabled() bool { c, err := loadConnectors(); return err == nil && c.Mirror }

func (a *App) inventoryReport(r *http.Request, d *operationsData) error {
	ctx := r.Context()
	d.After = caseNumber(r.URL.Query().Get("after"))
	d.Search = strings.TrimSpace(r.URL.Query().Get("q"))
	if d.After < 0 || len(d.Search) > 200 {
		return securityevents.ErrInvalid
	}
	rows, err := a.DB.QueryContext(ctx, `WITH visible AS (SELECT d.id,d.hostname FROM devices d WHERE d.id>? AND `+a.deviceScopeSQL("d.id")+`
 AND (instr(lower(d.hostname),lower(?))>0 OR EXISTS(SELECT 1 FROM software sw WHERE sw.device_id=d.id AND instr(lower(sw.name),lower(?))>0))
 ORDER BY d.id LIMIT 51)
 SELECT DISTINCT d.id,d.hostname,coalesce(s.name,''),coalesce(s.version,'') FROM visible d LEFT JOIN software s ON s.device_id=d.id ORDER BY d.id`, d.After, d.Search, d.Search)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var host, name, version string
		if err = rows.Scan(&id, &host, &name, &version); err != nil {
			return err
		}
		n := len(d.Inventory)
		if n == 0 || d.Inventory[n-1].ID != id {
			if n == 50 {
				d.Next = d.Inventory[n-1].ID
				break
			}
			d.Inventory = append(d.Inventory, inventoryResult{ID: id, Host: host})
		}
		if name != "" && version != "" {
			v := &d.Inventory[len(d.Inventory)-1]
			v.software = append(v.software, [2]string{name, version})
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	d.Programs = map[string]int{}
	for i := range d.Inventory {
		v := &d.Inventory[i]
		v.Versions = len(v.software)
		hits, e := a.Events.DeviceCatalog(ctx, v.ID, v.software, d.MirrorEnabled)
		if e != nil {
			return e
		}
		a.Events.Prioritize(hits)
		v.Preview = hits[:min(8, len(hits))]
		seen := map[string]bool{}
		for _, m := range hits {
			switch {
			case m.Reason != "":
				v.Excluded++
			case m.Review:
				v.Review++
			default:
				v.Active++
				if m.KEV {
					v.Urgent++
				}
				if !seen[m.Product] {
					seen[m.Product] = true
					d.Programs[m.Product]++
				}
				if v.First == "" || m.Score > v.Highest {
					v.Highest = m.Score
					v.First = m.CVE
				}
			}
		}
	}
	sort.SliceStable(d.Inventory, func(i, j int) bool {
		if d.Inventory[i].Urgent != d.Inventory[j].Urgent {
			return d.Inventory[i].Urgent > d.Inventory[j].Urgent
		}
		return d.Inventory[i].Highest > d.Inventory[j].Highest
	})
	return nil
}

func (a *App) patchTasks(r *http.Request, d *operationsData, ids []int64) error {
	q := r.URL.Query()
	d.TaskFilter = q.Get("tasks")
	page := caseNumber(q.Get("page"))
	if page < 0 || page > 100000 {
		return securityevents.ErrInvalid
	}
	page = max(1, page)
	var owner int64
	switch d.TaskFilter {
	case "mine":
		owner = d.User.ID
	case "late", "all":
	default:
		return securityevents.ErrInvalid
	}
	rows, err := a.Events.PatchTasks(r.Context(), ids, owner, d.TaskFilter == "late", int(page-1)*40)
	if err != nil {
		return err
	}
	if len(rows) > 40 {
		d.Next = page + 1
		rows = rows[:40]
	}
	d.After = page - 1
	d.Tasks = rows
	d.DeviceNames = map[int64]string{}
	for _, v := range rows {
		if _, ok := d.DeviceNames[v.Device]; ok {
			continue
		}
		var host string
		if err = a.DB.QueryRowContext(r.Context(), "SELECT hostname FROM devices WHERE id=? AND "+a.deviceScopeSQL("devices.id"), v.Device).Scan(&host); err != nil {
			return err
		}
		d.DeviceNames[v.Device] = host
	}
	people, err := a.findingAdmins(r)
	if err != nil {
		return err
	}
	d.OwnerNames = map[int64]string{}
	for _, p := range people {
		d.OwnerNames[p.ID] = p.Name
	}
	return nil
}
