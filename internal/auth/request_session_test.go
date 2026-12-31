package auth

import "testing"

func TestRequestSessionIsolation(t *testing.T) {
	d := testDB(t)
	id := newUser(t, d, "operator", "user")
	token, err := CreateSession(d, id)
	if err != nil {
		t.Fatal(err)
	}
	// Без простаивающих соединений каждое обращение к БД увеличит MaxIdleClosed.
	d.SetMaxIdleConns(0)
	r, u := AuthenticateRequest(d, reqWith(token))
	if u == nil || u.ID != id {
		t.Fatal("missing user")
	}
	u.Role = "admin"
	closed := d.Stats().MaxIdleClosed
	for range 2 {
		got := CurrentUser(d, r)
		if got == nil || got.Role != "user" {
			t.Fatal("shared mutable user")
		}
		got.Role = "admin"
	}
	if d.Stats().MaxIdleClosed != closed {
		t.Fatal("repeated session query")
	}
	if CurrentUser(testDB(t), r) != nil {
		t.Fatal("session reused in another database")
	}
	r.Header.Set("Cookie", "session=invalid")
	if CurrentUser(d, r) != nil {
		t.Fatal("session reused after cookie change")
	}
	r.Header.Set("Cookie", "session="+token)
	DeleteSession(d, token)
	if CurrentUser(d, r.Clone(r.Context())) != nil {
		t.Fatal("clone inherited revoked session")
	}
	if _, got := AuthenticateRequest(d, r); got != nil {
		t.Fatal("dispatcher reused revoked session")
	}
}
