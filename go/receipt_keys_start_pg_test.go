package main

// #676 on the PostgreSQL kind: the admissions are the documents of no
// scope, which the rows of no scope and every scope's view are held to.

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// pgReceiptKeyID is the keyId of session's first receipt in kind's rows.
func pgReceiptKeyID(t *testing.T, kind storeKind, session string) string {
	t.Helper()
	data, err := kind.receipts().getEntry(session, "0")
	if err != nil {
		t.Fatal(err)
	}
	return receiptKeyID(data)
}

// A gateway with receiptKeyWindow on the PostgreSQL kind signs receipts of
// no scope and of a scope's view under admitted keys, stops, and starts
// again over them.
func TestAPostgresGatewayWithReceiptKeyWindowStartsAgainOverItsReceipts(t *testing.T) {
	for _, c := range admittedStarts() {
		t.Run(c.name, func(t *testing.T) {
			kind, _ := pgTestKind(t, "", nil)
			sig := c.signer(t)
			sources := ksSources()
			sources["screening-a"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}
			g, err := newGatewayServiceOnSigned(kind, testSeed, sig, c.authority, sources)
			if err != nil {
				t.Fatal(err)
			}
			if err := g.startReceiptKeys(3600); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Format(admissionStampLayout)
			if err := c.mint(t, g.store, "s1", now); err != nil {
				t.Fatal(err)
			}
			if err := c.mint(t, g.scoped["scope-a"], "s2", now); err != nil {
				t.Fatal(err)
			}
			admitted := g.store.receiptKeys.keys[0].key.keyID
			view, err := kind.inScope("scope-a")
			if err != nil {
				t.Fatal(err)
			}
			if pgReceiptKeyID(t, kind, "s1") != admitted || pgReceiptKeyID(t, view, "s2") != admitted {
				t.Fatal("the first receipts are not under the admitted key")
			}
			g.closeReceiptKeys()
			if _, err := newGatewayServiceOnSigned(kind, testSeed, sig, c.authority, sources); err != nil {
				t.Fatalf("the gateway does not start again over its own receipts: %v", err)
			}
		})
	}
}

// Series whose first receipts are under two short-lived keys, either side
// of a window's end, start again on the PostgreSQL kind.
func TestPostgresFirstReceiptsUnderTwoAdmittedKeysStartAgain(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	g, err := newGatewayServiceOnSigned(kind, testSeed, nil, "gateway:test", ksSources())
	if err != nil {
		t.Fatal(err)
	}
	ring, err := newReceiptKeyRing(time.Hour, g.store.signing, pgAdmissionWriter(kind.ofNoScope().documents()), nil)
	if err != nil {
		t.Fatal(err)
	}
	first, second := mintAcrossAWindow(t, g.store, ring)
	if pgReceiptKeyID(t, kind, "s1") != first || pgReceiptKeyID(t, kind, "s2") != second {
		t.Fatal("the series are not under the two admitted keys")
	}
	if _, err := newGatewayServiceOnSigned(kind, testSeed, nil, "gateway:test", ksSources()); err != nil {
		t.Fatalf("first receipts under two admitted keys: %v", err)
	}
}

// Each case on the PostgreSQL kind, its admissions the documents of no
// scope, read by the kind's own loader and, as gateway store rotate-key
// reads them, in a transaction.
func TestThePostgresStartCheckReadsAFirstReceiptThroughItsAdmission(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	docs := kind.ofNoScope().documents()
	keys, own, cases := admissionCases(t)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			revisions := map[string]string{}
			for j, line := range c.lines {
				name := fmt.Sprintf("%scase-%d-%d", pgAdmissionDocument, i, j)
				rev, err := docs.putDocument(name, []byte(line), noRevision)
				if err != nil {
					t.Fatal(err)
				}
				revisions[name] = rev
			}
			defer func() {
				for name, rev := range revisions {
					if err := docs.deleteDocument(name, rev); err != nil {
						t.Fatal(err)
					}
				}
			}()
			judgeAdmissionCase(t, c, keys, own, kindAdmissions(kind))
			conn, err := kind.pool.acquire(time.Now().Add(5 * time.Second))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { conn.broken = true; kind.pool.release(conn) }()
			if _, err := conn.exec(pgWriteCommitted.begin()); err != nil {
				t.Fatal(err)
			}
			if err := kind.settings(conn); err != nil {
				t.Fatal(err)
			}
			inTx, err := pgAdmissionsTx(pgTx{conn})
			if err != nil {
				t.Fatal(err)
			}
			judgeAdmissionCase(t, c, keys, own, inTx)
			if _, err := conn.exec("ROLLBACK"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
