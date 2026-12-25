package main

// gateway export --timeout on the PostgreSQL kind (#827): it bounds the
// export's store operations in place of storage.operationSeconds. Skips
// without a server.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An export whose cut waits for gateway.entries, taken by another session
// once the export opened its kind and held for 1.5 seconds past the moment
// the export is seen waiting, ends as the
// export it is under --timeout 30, though storage.operationSeconds is 1: the
// cut's statements wait within the command's bound, not the configuration's.
// Under storage.operationSeconds alone, the same wait is refused at its
// bound of one second, and the export with it.
func TestAPostgresTheExportsTimeoutBoundsItsStoreOperations(t *testing.T) {
	s := newPgScopeExportStore(t)
	text := readFile(t, s.config)
	if !strings.Contains(text, `"connections":2}`) {
		t.Fatalf("the configuration's storage member is not as the test reads it: %s", text)
	}
	config := filepath.Join(s.dir, "engine-short.json")
	if err := os.WriteFile(config, []byte(strings.Replace(text, `"connections":2}`, `"connections":2,"operationSeconds":1}`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	// export runs the command with args; once it has opened its kind
	// (exportKindOpened), another session takes gateway.entries, and lets it
	// go 1.5 seconds after the export's cut is seen waiting for it
	export := func(args ...string) (int, string, string) {
		t.Helper()
		holder, err := pgConnect(s.db.migrator, time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		defer holder.close()
		locked := make(chan error, 1)
		setHook(t, &exportKindOpened, func() {
			locked <- holder.script("BEGIN; SET LOCAL ROLE " + s.db.roles.owner + "; LOCK TABLE gateway.entries IN ACCESS EXCLUSIVE MODE")
		})
		out := filepath.Join(t.TempDir(), "export")
		var stdout, stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- cmdExport(append([]string{"--config", config, "--out", out}, args...), &stdout, &stderr)
		}()
		select {
		case err := <-locked:
			if err != nil {
				t.Fatal(err)
			}
		case code := <-done:
			t.Fatalf("the export (%q) ended before it opened its kind: exit %d, %s", args, code, stderr.String())
		}
		waiting := false
		for range 500 {
			rows := pgTestQuery(t, s.db.migrator, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_locks l
				JOIN pg_catalog.pg_class c ON c.oid = l.relation
				JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
				WHERE NOT l.granted AND n.nspname = 'gateway' AND c.relname = 'entries'`)
			if n, _ := pgInt8(rows.rows[0][0]); n > 0 {
				waiting = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if waiting {
			time.Sleep(1500 * time.Millisecond)
		}
		if err := holder.script(`ROLLBACK`); err != nil {
			t.Fatal(err)
		}
		code := <-done
		if !waiting {
			t.Fatalf("the export (%q) was never seen waiting for gateway.entries: exit %d, %s", args, code, stderr.String())
		}
		return code, stdout.String(), stderr.String()
	}
	if code, stdout, stderr := export("--timeout", "30"); code != 0 || !strings.Contains(stdout, `"sessions":`) {
		t.Fatalf("the export under --timeout 30, its cut held 1.5 s: exit %d, %q %q", code, stdout, stderr)
	}
	// the server's lock_timeout and the connection's deadline are the same
	// second: either ends the wait first
	if code, _, stderr := export(); code != 1 || !strings.HasPrefix(stderr, "export: the store's cut: ") ||
		!strings.Contains(stderr, "SQLSTATE 55P03") && !strings.Contains(stderr, pgStatementDeadline) {
		t.Fatalf("the export under storage.operationSeconds 1, its cut held 1.5 s: exit %d, %q; want its bound refusing it", code, stderr)
	}
}

// The export's view is bounded by --timeout, past storage.operationSeconds'
// 600 too, and the kind it was opened from keeps its own bound; without the
// flag the export reads by the kind itself.
func TestAPostgresTheExportsViewIsBoundByItsTimeout(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	k := mustPgKind(t, db)
	if exportBoundBy(k, 0) != k {
		t.Fatal("without --timeout the export reads by a view of its own")
	}
	view := exportBoundBy(k, 3600*time.Second)
	if view.operation != 3600*time.Second || k.operation != pgDefaultOperation {
		t.Fatalf("the export's view is bounded by %v and the kind by %v", view.operation, k.operation)
	}
	err := view.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT pg_catalog.current_setting('statement_timeout'), pg_catalog.current_setting('lock_timeout')`)
		if err != nil {
			return err
		}
		if got := string(rows.rows[0][0]) + " " + string(rows.rows[0][1]); got != "1h 1h" {
			t.Errorf("the export's transaction is bounded by %q, want an hour for its statements and its lock waits", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
