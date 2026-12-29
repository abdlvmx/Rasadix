package directory

import (
	"path/filepath"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"rasadix/internal/config"
	"rasadix/internal/db"
)

func TestEntryMapping(t *testing.T) {
	a := person(ldap.NewEntry("CN=A,OU=IT,DC=example", map[string][]string{
		"ObjectGUID": {"0123456789abcdef"}, "cn": {"A"}, "samaccountname": {"test"}, "userAccountControl": {"514"},
	}), true)
	if !a.Disabled || a.Dept != "IT" || a.Login != "test" || len(a.Key) != 32 {
		t.Fatal(a)
	}
	b := person(ldap.NewEntry("uid=test,ou=staff,dc=example", map[string][]string{
		"entryUUID": {"uuid"}, "uid": {"test"}, "displayName": {"Name"}, "ou": {"Operations"},
	}), false)
	if b.Disabled || b.Dept != "Operations" || b.Name != "Name" || b.Key != "uuid" {
		t.Fatal(b)
	}
}

func TestDirectoryRoundTrip(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "sync.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = db.InitSchema(d); err != nil {
		t.Fatal(err)
	}
	c := config.Directory{Kind: "ad", URL: "ldaps://example.org", Accounts: true}
	people := []Person{{Key: "1", Name: "Name", Login: "employee", Dept: "Ops"}, {Key: "2", Name: "Conflict", Login: "ADMIN", Dept: "Skip"}}
	if _, err = d.Exec("INSERT INTO users(username,password_hash,role) VALUES('admin','test','admin')"); err != nil {
		t.Fatal(err)
	}
	check := func(sql string, want int) {
		t.Helper()
		var got int
		if err := d.QueryRow(sql).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: %v got %d want %d", sql, err, got, want)
		}
	}
	run := func(token string) Plan {
		t.Helper()
		plan, err := Sync(t.Context(), d, c, people, token)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	p := run("")
	if p.New != 1 || p.Skipped != 1 || p.Departments != 1 || p.Accounts != 1 {
		t.Fatal(p)
	}
	check("SELECT count(*) FROM employees", 0)
	check("SELECT count(*) FROM departments", 0)
	people[0].Phone = "123"
	if _, err := Sync(t.Context(), d, c, people, p.Token); err != ErrChanged {
		t.Fatal(err)
	}
	check("SELECT count(*) FROM employees", 0)
	run(run("").Token)
	check("SELECT count(*) FROM users JOIN user_device_access ON users.id=user_id WHERE role='viewer' AND is_active=0 AND mode='groups'", 1)
	p = run("")
	if p.New+p.Updated+p.Departments+p.Accounts != 0 {
		t.Fatal(p)
	}
	if _, err = d.Exec("UPDATE users SET is_active=1 WHERE username='employee'"); err != nil {
		t.Fatal(err)
	}
	people[0].Disabled = true
	people[0].Login = "renamed"
	people[0].Dept = "IT"
	run(run("").Token)
	check("SELECT count(*) FROM employees JOIN departments ON departments.id=department_id WHERE name='IT' AND is_active=0", 1)
	check("SELECT count(*) FROM users WHERE username='renamed' AND is_active=0", 1)
	check("SELECT count(*) FROM employees", 1)
	check("SELECT count(*) FROM users WHERE username='admin' AND is_active=1", 1)
}
