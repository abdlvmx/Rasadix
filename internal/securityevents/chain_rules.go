//go:build !standard

package securityevents

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

type ChainRule struct {
	Scenario
	ID, Revision                                            int64
	Name, Match, Severity, ExceptIP, ExceptUser, ExceptHost string
	Threshold, Minutes, After                               int
	Enabled, RequirePrivilege                               bool
	Sources                                                 []int64
}

func NewChainRule() ChainRule {
	return ChainRule{Match: "strict", Severity: "Высокая", Threshold: 5, Minutes: 10, After: 5}
}
func (r ChainRule) Selected(id int64) bool { return slices.Contains(r.Sources, id) }
func (s *Store) ChainRules(ctx context.Context) ([]ChainRule, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,revision,config FROM chain_rules ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []ChainRule
	for rows.Next() {
		var r ChainRule
		var raw string
		var id, rev int64
		if err = rows.Scan(&id, &rev, &raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, err
		}
		r.ID = id
		r.Revision = rev
		rules = append(rules, r)
	}
	return rules, rows.Err()
}
func (s *Store) validateChain(ctx context.Context, r *ChainRule) error {
	r.Name = strings.TrimSpace(r.Name)
	r.ExceptUser = strings.TrimSpace(r.ExceptUser)
	r.ExceptHost = strings.ToLower(strings.TrimSpace(r.ExceptHost))
	if r.Name == "" || len(r.Name) > 400 || len(r.ExceptUser) > 512 || len(r.ExceptHost) > 512 ||
		r.Threshold < 1 || r.Threshold > 1000 || r.Minutes < 1 || r.Minutes > 1440 || r.After < 0 || r.After > 1440 || r.RequirePrivilege && r.After == 0 ||
		r.Match == "scenario" && !r.Scenario.valid() ||
		!slices.Contains([]string{"scenario", "strict", "user_ip", "user_host", "ip", "block_ip"}, r.Match) ||
		!slices.Contains([]string{"Низкая", "Средняя", "Высокая", "Критическая"}, r.Severity) || len(r.Sources) > 201 {
		return ErrInvalid
	}
	if r.ExceptIP != "" {
		r.ExceptIP = normalizedIP(strings.TrimSpace(r.ExceptIP))
		if r.ExceptIP == "" {
			return ErrInvalid
		}
	}
	if len(r.Sources) > 0 {
		data, _ := json.Marshal(r.Sources)
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT id FROM external_sources UNION ALL SELECT 0) WHERE id IN (SELECT value FROM json_each(?))`, string(data)).Scan(&count); err != nil {
			return err
		}
		if count != len(r.Sources) {
			return ErrInvalid
		}
	}
	return nil
}
func (s *Store) SaveChainRule(ctx context.Context, r ChainRule) (int64, error) {
	if err := s.validateChain(ctx, &r); err != nil {
		return 0, err
	}
	id, rev := r.ID, r.Revision
	r.ID = 0
	r.Revision = 0
	raw, _ := json.Marshal(r)
	q := "INSERT INTO chain_rules(config) SELECT ? WHERE (SELECT count(*) FROM chain_rules)<32"
	args := []any{string(raw)}
	if id != 0 || rev != 0 {
		if id < 1 || rev < 1 {
			return 0, ErrInvalid
		}
		q = "UPDATE chain_rules SET config=?,revision=revision+1 WHERE id=? AND revision=?"
		args = append(args, id, rev)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return 0, ErrFindingConflict
	}
	if id == 0 {
		return res.LastInsertId()
	}
	return id, nil
}
func (s *Store) PreviewChain(ctx context.Context, r ChainRule, days int) ([]ChainIncident, error) {
	if days != 1 && days != 7 {
		return nil, ErrInvalid
	}
	if err := s.validateChain(ctx, &r); err != nil {
		return nil, err
	}
	now := s.now()
	return s.runChain(ctx, r, now.Add(-time.Duration(days)*24*time.Hour), now)
}
func (s *Store) Chains(ctx context.Context, from, to time.Time) ([]ChainIncident, error) {
	rules, err := s.ChainRules(ctx)
	if err != nil {
		return nil, err
	}
	var out []ChainIncident
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		hits, err := s.runChain(ctx, r, from, to)
		if err != nil {
			return nil, err
		}
		out = append(out, hits...)
	}
	slices.SortStableFunc(out, func(a, b ChainIncident) int { return b.at.Compare(a.at) })
	return out[:min(20, len(out))], nil
}
