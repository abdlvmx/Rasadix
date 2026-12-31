//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

type Article struct {
	ID          int64
	Title, Body string
}

func (s *Store) Articles(ctx context.Context) ([]Article, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,title,body FROM knowledge ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Article
	for rows.Next() {
		var v Article
		if err = rows.Scan(&v.ID, &v.Title, &v.Body); err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, rows.Err()
}
func (s *Store) WriteArticle(ctx context.Context, id int64, title, body string) error {
	if id > 0 {
		_, err := s.db.ExecContext(ctx, "DELETE FROM knowledge WHERE id=?", id)
		return err
	}
	title = strings.TrimSpace(title)
	body = strings.TrimSpace(body)
	if title == "" || body == "" || !boundedText(title, 300, false) || !boundedText(body, 12000, true) {
		return ErrInvalid
	}
	res, err := s.db.ExecContext(ctx, "INSERT INTO knowledge(title,body) SELECT ?,? WHERE (SELECT count(*) FROM knowledge)<200", title, body)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrInvalid
	}
	return nil
}

type Reference struct{ Label, Excerpt string }

func (s *Store) References(ctx context.Context, admin bool, ids []int64, query string, exclude int64) ([]Reference, error) {
	terms := map[string]bool{}
	for _, word := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len([]rune(word)) >= 4 {
			terms[word] = true
		}
		if len(terms) >= 24 {
			break
		}
	}
	if len(terms) == 0 {
		return nil, nil
	}
	type match struct {
		ref   Reference
		score int
	}
	var matches []match
	rank := func(label, body string) {
		title := strings.ToLower(label)
		text := strings.ToLower(body)
		n := 0
		pos := len(body)
		for word := range terms {
			if strings.Contains(title, word) {
				n += 3
			}
			if i := strings.Index(text, word); i >= 0 {
				n++
				pos = min(i, pos)
			}
		}
		if n == 0 {
			return
		}
		start := 0
		if pos < len(body) {
			start = max(0, len([]rune(text[:pos]))-120)
		}
		excerpt := []rune(body)
		start = min(start, len(excerpt))
		matches = append(matches, match{Reference{label, string(excerpt[start:min(len(excerpt), start+600)])}, n})
	}
	docs, err := s.Articles(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range docs {
		rank(fmt.Sprintf("KB-%d · %s", d.ID, d.Title), d.Body)
	}
	scope, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,title,result FROM investigations i WHERE parent=0 AND state IN ('closed','false_positive') AND result<>'' AND id<>? AND stamp>=?`+caseScopeSQL+` ORDER BY stamp DESC,id DESC LIMIT 200`, exclude, s.now().AddDate(0, 0, -7).UnixMilli(), admin && ids == nil, ids == nil, string(scope), string(scope))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var title, result string
		if err = rows.Scan(&id, &title, &result); err != nil {
			return nil, err
		}
		rank(fmt.Sprintf("INC-%d · %s", id, title), result)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].score > matches[j].score })
	var out []Reference
	for _, m := range matches[:min(len(matches), 3)] {
		out = append(out, m.ref)
	}
	return out, nil
}

type Branch struct {
	ID                           int64
	Name, Organization, Day      string
	Devices, Open, High, Overdue int
	Scheduled, Mail              bool
	Change, HighChange           int
}

func (s *Store) ConfigureBranch(ctx context.Context, id int64, name string, scheduled, mail bool) error {
	name = strings.TrimSpace(name)
	if id <= 0 || !boundedText(name, 240, false) {
		return ErrInvalid
	}
	if name == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM branch_config WHERE group_id=?", id)
		return err
	}
	// 0 off, 1 archive only (legacy), 2 archive and email.
	mode := 0
	if scheduled {
		mode = 1
		if mail {
			mode = 2
		}
	}
	_, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO branch_config VALUES(?,?,?)", id, name, mode)
	return err
}
func (s *Store) Branches(ctx context.Context) (map[int64]Branch, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT b.group_id,organization,scheduled>0,scheduled=2,coalesce(max(day),'') FROM branch_config b LEFT JOIN branch_snapshots s ON s.group_id=b.group_id GROUP BY b.group_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := map[int64]Branch{}
	for rows.Next() {
		var b Branch
		if err = rows.Scan(&b.ID, &b.Organization, &b.Scheduled, &b.Mail, &b.Day); err != nil {
			return nil, err
		}
		list[b.ID] = b
	}
	return list, rows.Err()
}

// Claim a single daily delivery only if the administrator still opts in.
func (s *Store) Snapshot(ctx context.Context, b Branch) (bool, error) {
	now := s.now().UTC()
	mode := 1
	if b.Mail {
		mode = 2
	}
	result, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO branch_snapshots SELECT group_id,?,?,?,?,? FROM branch_config WHERE scheduled=? AND group_id=?", now.Format("2006-01-02"), b.Devices, b.Open, b.High, b.Overdue, mode, b.ID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM branch_snapshots WHERE day<?", now.AddDate(0, 0, -29).Format("2006-01-02"))
	return b.Mail, err
}
func (s *Store) BranchHistory(ctx context.Context, id int64) ([]Branch, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT day,devices,opened,urgent,late FROM branch_snapshots WHERE group_id=? ORDER BY day DESC LIMIT 30", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Branch
	for rows.Next() {
		var b Branch
		if err = rows.Scan(&b.Day, &b.Devices, &b.Open, &b.High, &b.Overdue); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	for i := 0; i+1 < len(out); i++ {
		out[i].Change = out[i].Open - out[i+1].Open
		out[i].HighChange = out[i].High - out[i+1].High
	}
	return out, rows.Err()
}
