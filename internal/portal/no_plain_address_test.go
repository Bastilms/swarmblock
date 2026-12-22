package portal

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	_ "modernc.org/sqlite" // the driver the store uses, for reading the raw database
)

// plainAddressInDatabase reads every column of every table and reports the tables holding the address.
func plainAddressInDatabase(t *testing.T, path, address string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	tables.Close()
	var hits []string
	for _, name := range names {
		rows, err := db.Query(`SELECT * FROM "` + name + `"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				var text string
				switch x := v.(type) {
				case string:
					text = x
				case []byte:
					text = string(x)
				default:
					continue
				}
				if strings.Contains(strings.ToLower(text), address) {
					hits = append(hits, name+"."+cols[i])
				}
			}
		}
		rows.Close()
	}
	return hits
}

// The address is in no text or blob column after registration, login, ban and unban.
func TestNoPlainAddressInTheDatabaseAfterAnyStep(t *testing.T) {
	const address = "alice@example.com"
	f := newFixture(t, nil)
	check := func(step string) {
		t.Helper()
		if hits := plainAddressInDatabase(t, f.dbPath, address); len(hits) > 0 {
			t.Fatalf("plain address after %s in %v", step, hits)
		}
	}
	cookie := f.signIn(address) // registration by link
	check("registration")
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != 200 {
		t.Fatalf("account: %d", resp.StatusCode)
	}
	f.signIn(address) // a second login of the known account
	check("login")
	acc, err := f.st.AccessAccountByIdentity(context.Background(), f.keys.IdentityHash(address))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, f.admin, acc.ID, true); err != nil {
		t.Fatal(err)
	}
	check("ban")
	if err := f.svc.Unban(f.ctx, f.admin, address); err != nil {
		t.Fatal(err)
	}
	check("unban")
}

// The scan itself finds the address where it is stored as text (positive control of the test above).
func TestPlainAddressScanFindsStoredText(t *testing.T) {
	const address = "alice@example.com"
	f := newFixture(t, nil)
	if _, err := f.st.AppendAudit(f.ctx, store.AuditEvent{AtMs: 1, Actor: "test", Action: "control", Details: []byte(`{"x":"` + address + `"}`)}); err != nil {
		t.Fatal(err)
	}
	if len(plainAddressInDatabase(t, f.dbPath, address)) == 0 {
		t.Fatal("scan does not see a plain address")
	}
}
