package directory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"rasadix/internal/config"
	"rasadix/internal/deviceaccess"
)

type Change struct {
	Person
	Action, Account string
}
type Plan struct {
	Rows                                         []Change
	New, Updated, Skipped, Departments, Accounts int
	Token                                        string
}

var ErrChanged = errors.New("Данные изменились. Повторите предварительный просмотр.")

// Preview and apply run the same statements. Only a matching, non-empty
// confirmation commits them. No network operations occur under the transaction.
func Sync(ctx context.Context, db *sql.DB, c config.Directory, people []Person, confirmation string) (Plan, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Plan{}, err
	}
	defer tx.Rollback()
	source := c.Kind + "|" + strings.ToLower(strings.TrimSuffix(c.URL, "/"))
	sort.Slice(people, func(i, j int) bool { return people[i].Key < people[j].Key })
	ids, logins, mails := map[string]int{}, map[string]int{}, map[string]int{}
	for _, p := range people {
		ids[p.Key]++
		logins[strings.ToLower(p.Login)]++
		mails[strings.ToLower(p.Email)]++
	}
	var plan Plan
	for _, p := range people {
		row := Change{Person: p, Account: "—"}
		switch {
		case p.Key == "" || p.Name == "" || p.Login == "":
			row.Action = "Нет ID, имени или логина"
		case ids[p.Key] > 1 || logins[strings.ToLower(p.Login)] > 1 || p.Email != "" && mails[strings.ToLower(p.Email)] > 1:
			row.Action = "Дубликат в каталоге"
		default:
			if err := merge(ctx, tx, source, c.Accounts, &row, &plan); err != nil {
				return Plan{}, err
			}
		}
		switch row.Action {
		case "Создать":
			plan.New++
		case "Обновить":
			plan.Updated++
		case "Без изменений":
		default:
			plan.Skipped++
		}
		plan.Rows = append(plan.Rows, row)
	}
	raw, err := json.Marshal([]any{source, c.Base, c.Accounts, plan})
	if err != nil {
		return Plan{}, err
	}
	plan.Token = fmt.Sprintf("%x", sha256.Sum256(raw))
	if confirmation == "" {
		return plan, nil
	}
	if confirmation != plan.Token {
		return Plan{}, ErrChanged
	}
	return plan, tx.Commit()
}

func merge(ctx context.Context, tx *sql.Tx, source string, accounts bool, r *Change, plan *Plan) error {
	var emp, user int64
	err := tx.QueryRow("SELECT coalesce(employee_id,0),coalesce(user_id,0) FROM directory_links WHERE source=? AND external_id=?", source, r.Key).Scan(&emp, &user)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	var conflict bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM employees WHERE id<>? AND ?<>'' AND email=? COLLATE NOCASE)
 OR EXISTS(SELECT 1 FROM users WHERE id<>? AND (username=? COLLATE NOCASE OR (?<>'' AND email=? COLLATE NOCASE)))
 OR EXISTS(SELECT 1 FROM users WHERE id=? AND role<>'viewer')`, emp, r.Email, r.Email, user, r.Login, r.Email, r.Email, user).Scan(&conflict)
	if err != nil {
		return err
	}
	if conflict {
		r.Action = "Конфликт с локальной записью"
		return nil
	}
	var dept any
	if r.Dept != "" {
		res, err := tx.Exec("INSERT INTO departments(name) VALUES(?) ON CONFLICT(name) DO NOTHING", r.Dept)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			plan.Departments++
		}
		var id int64
		if err := tx.QueryRow("SELECT id FROM departments WHERE name=?", r.Dept).Scan(&id); err != nil {
			return err
		}
		dept = id
	}
	r.Action = "Без изменений"
	if emp == 0 {
		res, err := tx.Exec("INSERT INTO employees(full_name,position,email,phone,department_id,is_active) VALUES(?,?,?,?,?,?)", r.Name, r.Title, r.Email, r.Phone, dept, !r.Disabled)
		if err != nil {
			return err
		}
		emp, err = res.LastInsertId()
		if err != nil {
			return err
		}
		r.Action = "Создать"
	} else {
		res, err := tx.Exec(`UPDATE employees SET full_name=?,position=?,email=?,phone=?,department_id=?,is_active=?
 WHERE id=? AND (full_name,position,email,phone,department_id,is_active) IS NOT (?,?,?,?,?,?)`, r.Name, r.Title, r.Email, r.Phone, dept, !r.Disabled, emp, r.Name, r.Title, r.Email, r.Phone, dept, !r.Disabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			r.Action = "Обновить"
		}
	}
	var linked any
	if accounts && user == 0 {
		res, err := tx.Exec(`INSERT INTO users(username,full_name,email,role,password_hash,is_active) VALUES(?,?,?,'viewer','!',0)`, r.Login, r.Name, r.Email)
		if err != nil {
			return err
		}
		user, err = res.LastInsertId()
		if err != nil {
			return err
		}
		if err = deviceaccess.InitialScope(ctx, tx, user, "groups", nil); err != nil {
			return err
		}
		r.Account = "Создать отключённой"
		plan.Accounts++
	} else if user != 0 {
		r.Account = "Связана"
		res, err := tx.Exec(`UPDATE users SET username=?,full_name=?,email=?,is_active=CASE WHEN ? THEN 0 ELSE is_active END
 WHERE id=? AND ((username,full_name,email) IS NOT (?,?,?) OR (? AND is_active=1))`, r.Login, r.Name, r.Email, r.Disabled, user, r.Login, r.Name, r.Email, r.Disabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			r.Action = "Обновить"
		}
		if r.Disabled {
			r.Account = "Отключена в каталоге"
			if _, err = tx.Exec("DELETE FROM sessions WHERE user_id=?", user); err != nil {
				return err
			}
		}
	}
	if user != 0 {
		linked = user
	}
	_, err = tx.Exec(`INSERT INTO directory_links(source,external_id,employee_id,user_id,disabled) VALUES(?,?,?,?,?)
 ON CONFLICT(source,external_id) DO UPDATE SET employee_id=excluded.employee_id,user_id=excluded.user_id,disabled=excluded.disabled`, source, r.Key, emp, linked, r.Disabled)
	return err
}
