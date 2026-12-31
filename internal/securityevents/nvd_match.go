//go:build !standard

package securityevents

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var nvdID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

type cpeRule struct {
	Vulnerable                                                                                       bool
	Criteria, VersionStartIncluding, VersionStartExcluding, VersionEndIncluding, VersionEndExcluding string
}
type nvdRecord struct {
	ID, LastModified, VulnStatus string
	Metrics                      map[string][]struct {
		Type     string
		CVSSData struct{ BaseScore *float64 }
	}
	Configurations []struct {
		Operator string
		Negate   bool
		Nodes    []struct {
			Operator string
			Negate   bool
			CPEMatch []cpeRule
		}
	}
}

func normalizedProduct(v string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '+' && r != '#' }), " ")
}

func (c nvdRecord) index(ctx context.Context, insert *sql.Stmt) error {
	if strings.EqualFold(c.VulnStatus, "Rejected") {
		return nil
	}
	var score *float64
	for _, ver := range []string{"V40", "V31", "V30", "V2"} {
		for _, metric := range c.Metrics["cvssMetric"+ver] {
			if metric.CVSSData.BaseScore != nil && (score == nil || metric.Type == "Primary") {
				score = metric.CVSSData.BaseScore
			}
		}
		if score != nil {
			break
		}
	}
	for _, cfg := range c.Configurations {
		if cfg.Negate {
			continue
		}
		for _, node := range cfg.Nodes {
			if node.Negate {
				continue
			}
			for _, rule := range node.CPEMatch {
				if !rule.Vulnerable || !strings.HasPrefix(rule.Criteria, "cpe:2.3:a:") {
					continue
				}
				parts := strings.Split(rule.Criteria, ":")
				if len(parts) != 13 || parts[5] == "-" {
					continue
				}
				product := normalizedProduct(parts[4])
				if product == "" {
					continue
				}
				conditional := cfg.Operator == "AND" && len(cfg.Nodes) > 1 || node.Operator == "AND" && len(node.CPEMatch) > 1
				for _, v := range parts[6:] {
					if v != "*" {
						conditional = true
					}
				}
				lo, hi := rule.VersionStartIncluding, rule.VersionEndIncluding
				if lo == "" {
					lo = rule.VersionStartExcluding
				}
				if hi == "" {
					hi = rule.VersionEndExcluding
				}
				if _, err := insert.ExecContext(ctx, product, c.ID, score, rule.Criteria, lo, hi, rule.VersionStartIncluding != "", rule.VersionEndIncluding != "", conditional); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Numeric release components only. Do not guess distro revision, prerelease
// or vendor-specific ordering. An exact literal version can still match.
func compareRelease(a, b string) (int, bool) {
	if strings.EqualFold(a, b) {
		return 0, true
	}
	left, right := strings.Split(a, "."), strings.Split(b, ".")
	result := 0
	for i := 0; i < max(len(left), len(right)); i++ {
		var x, y uint64
		var err error
		if i < len(left) {
			x, err = strconv.ParseUint(left[i], 10, 64)
			if err != nil {
				return 0, false
			}
		}
		if i < len(right) {
			y, err = strconv.ParseUint(right[i], 10, 64)
			if err != nil {
				return 0, false
			}
		}
		if result == 0 {
			if x < y {
				result = -1
			} else if x > y {
				result = 1
			}
		}
	}
	return result, true
}

type nvdRange struct {
	Version, Lo, Hi      string
	IncludeLo, IncludeHi bool
}

func (r nvdRange) matches(v string) bool {
	if r.Version != "*" && !strings.EqualFold(v, r.Version) {
		return false
	}
	if r.Lo != "" {
		n, ok := compareRelease(v, r.Lo)
		if !ok || n < 0 || n == 0 && !r.IncludeLo {
			return false
		}
	}
	if r.Hi != "" {
		n, ok := compareRelease(v, r.Hi)
		if !ok || n > 0 || n == 0 && !r.IncludeHi {
			return false
		}
	}
	return true
}

var editionSuffix = regexp.MustCompile(`(?i)\s+\((x64|x86|32-bit|64-bit|x86_64|amd64|x64 [a-z-]+|x86 [a-z-]+)\)$`)

// Common display names that identify the vendor without a separate publisher column.
var knownNames = map[string][2]string{
	"google chrome": {"google", "chrome"}, "mozilla firefox": {"mozilla", "firefox"},
	"microsoft edge": {"microsoft", "edge chromium based"}, "vlc media player": {"videolan", "vlc media player"},
	"7 zip": {"7-zip", "7 zip"}, "adobe acrobat reader dc": {"adobe", "acrobat reader dc"},
	"winrar": {"rarlab", "winrar"}, "notepad++": {"notepad++", "notepad++"},
}

type installedName struct{ Product, Version, Vendor, Key string }

func productKeys(software [][2]string) []installedName {
	var out []installedName
	for _, pair := range software {
		version := strings.TrimSpace(pair[1])
		name := editionSuffix.ReplaceAllString(strings.TrimSpace(pair[0]), "")
		name = strings.TrimSuffix(name, " "+version)
		name = normalizedProduct(name)
		if name == "" || version == "" || version == "-" || version == "*" {
			continue
		}
		if alias, ok := knownNames[name]; ok {
			out = append(out, installedName{pair[0], pair[1], normalizedProduct(alias[0]), alias[1]})
			continue
		}
		out = append(out, installedName{pair[0], pair[1], "", name})
		// Vendor-prefixed names may have more than one word in the publisher.
		words := strings.Fields(name)
		for i := 1; i < len(words) && i <= 3; i++ {
			out = append(out, installedName{pair[0], pair[1], strings.Join(words[:i], " "), strings.Join(words[i:], " ")})
		}
	}
	return out
}

func (s *Store) queryNVD(ctx context.Context, software [][2]string) ([]PatchMatch, error) {
	keys := productKeys(software)
	if len(keys) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	db, err := s.mirrorDB(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT j.key,a.cve,a.score,a.criteria,a.lo,a.hi,a.include_lo,a.include_hi,a.conditional
 FROM json_each(?) j CROSS JOIN affected a WHERE a.name=json_extract(j.value,'$.Key')`, string(raw))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[[3]string]int{}
	var matches []PatchMatch
	for rows.Next() {
		var i int
		var v PatchMatch
		var score sql.NullFloat64
		var r nvdRange
		if err = rows.Scan(&i, &v.CVE, &score, &v.Criteria, &r.Lo, &r.Hi, &r.IncludeLo, &r.IncludeHi, &v.Review); err != nil {
			return nil, err
		}
		p := keys[i]
		parts := strings.Split(v.Criteria, ":")
		if len(parts) != 13 {
			continue
		}
		if p.Vendor != "" && p.Vendor != normalizedProduct(parts[3]) {
			continue
		}
		r.Version = parts[5]
		if !r.matches(strings.TrimSpace(p.Version)) {
			continue
		}
		v.Product, v.Version = p.Product, p.Version
		v.Score = score.Float64
		v.NoScore = !score.Valid
		v.Review = v.Review || p.Vendor == "" || r.Version == "*" && r.Lo == "" && r.Hi == ""
		v.Remedy = "Сверьте условия NVD и рекомендации поставщика перед обновлением."
		if r.Lo != "" {
			v.Bounds = "от " + r.Lo
			if !r.IncludeLo {
				v.Bounds += " (не включая)"
			}
		}
		if r.Hi != "" {
			v.Bounds += " до " + r.Hi
			if r.IncludeHi {
				v.Bounds += " включительно"
			} else {
				v.Bounds += " (не включая)"
			}
		}
		k := [3]string{v.Product, v.Version, v.CVE}
		if prev, ok := seen[k]; ok {
			if matches[prev].Review && !v.Review {
				matches[prev] = v
			}
			continue
		}
		seen[k] = len(matches)
		matches = append(matches, v)
	}
	return matches, rows.Err()
}

// Hand-maintained advisories and the organization's verified feed have
// precedence. Apply the same per-device exceptions to NVD-only rows.
func (s *Store) DeviceCatalog(ctx context.Context, id int64, software [][2]string, mirror bool) ([]PatchMatch, error) {
	out, err := s.Catalog(ctx, id, software)
	if err != nil || !mirror {
		return out, err
	}
	auto, err := s.NVDMatches(ctx, software)
	if err != nil || len(auto) == 0 {
		return out, err
	}
	type key = [3]string
	seen := map[key]bool{}
	for _, v := range out {
		seen[key{v.Product, v.Version, v.CVE}] = true
	}
	rows, err := s.db.QueryContext(ctx, "SELECT product,version,cve,reason,datetime(expires,'unixepoch') FROM patch_exclusions WHERE device_id=? AND expires>?", id, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	exceptions := map[key][2]string{}
	for rows.Next() {
		var k key
		var x [2]string
		if err = rows.Scan(&k[0], &k[1], &k[2], &x[0], &x[1]); err != nil {
			return nil, err
		}
		exceptions[k] = x
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, v := range auto {
		k := key{v.Product, v.Version, v.CVE}
		if seen[k] {
			continue
		}
		x := exceptions[k]
		v.Reason = x[0]
		v.Until = x[1]
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Review != b.Review {
			return !a.Review
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		return a.Product < b.Product
	})
	return out, nil
}

// Cache only product/version pairs, never device identifiers or exceptions.
// A committed feed invalidates the entire generation, including negative hits.
func (s *Store) NVDMatches(ctx context.Context, software [][2]string) ([]PatchMatch, error) {
	m := &s.mirror
	var missing [][2]string
	var hits []PatchMatch
	m.mu.Lock()
	generation := m.generation
	for _, p := range software {
		if result, ok := m.cache[p]; ok {
			hits = append(hits, result...)
		} else {
			missing = append(missing, p)
		}
	}
	m.mu.Unlock()
	if len(missing) == 0 {
		return hits, nil
	}
	fresh, err := s.queryNVD(ctx, missing)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if generation == m.generation && len(m.cache)+len(missing) <= 30000 && m.cachedHits+len(fresh) <= 50000 {
		if m.cache == nil {
			m.cache = make(map[[2]string][]PatchMatch)
		}
		for _, p := range missing {
			m.cache[p] = nil
		}
		for _, v := range fresh {
			k := [2]string{v.Product, v.Version}
			m.cache[k] = append(m.cache[k], v)
		}
		m.cachedHits += len(fresh)
	}
	return append(hits, fresh...), nil
}
