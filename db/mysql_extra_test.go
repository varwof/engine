// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

//go:build mysql

package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mysqlAdminDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("MYSQL_TEST_DSN not set, skipping MySQL integration test")
	}
	return dsn
}

func mysqlAdmin(t *testing.T) *sql.DB {
	t.Helper()
	dsn := mysqlAdminDSN(t)
	// Strip database name to connect as admin
	admin, err := sql.Open("mysql", dsn[:strings.Index(dsn, "/")+1]+"?"+dsn[strings.Index(dsn, "?")+1:])
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	t.Cleanup(func() { admin.Close() })
	return admin
}

// freshMySQL creates a uniquely-named database and returns an opened (migrated)
// DB on it, so repeated runs never collide on leftover rows.
func freshMySQL(t *testing.T) *DB {
	t.Helper()
	admin := mysqlAdmin(t)
	baseDSN := mysqlAdminDSN(t)
	name := fmt.Sprintf("pki_mysql_t%d", os.Getpid())
	if _, err := admin.Exec("DROP DATABASE IF EXISTS " + name); err != nil {
		t.Fatalf("drop test db: %v", err)
	}
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("create test db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS " + name)
	})
	// Replace database name in DSN
	dsn := baseDSN[:strings.Index(baseDSN, "/")+1] + name
	if idx := strings.Index(baseDSN, "?"); idx != -1 {
		dsn += baseDSN[idx:]
	}
	d, err := OpenWithDialect("", NewMySQLDialect(dsn))
	if err != nil {
		t.Fatalf("open MySQL %s: %v", name, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestMySQLConnect runs the full migrations against a real MariaDB and checks
// the resulting schema version.
func TestMySQLConnect(t *testing.T) {
	d := freshMySQL(t)
	ver, err := d.CurrentVersion()
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	t.Logf("MySQL schema version: %d/%d", ver, SchemaVersion())
	if ver != SchemaVersion() {
		t.Errorf("expected schema v%d, got v%d", SchemaVersion(), ver)
	}
}

// TestMySQLCertRoundtrip exercises insert/read/status/revoke/CRL on MariaDB,
// covering the dialect's placeholder and rebind paths end to end.
func TestMySQLCertRoundtrip(t *testing.T) {
	d := freshMySQL(t)
	rec := makeTestCert(t, 424242, "mysql-roundtrip.example.com")
	if err := d.InsertCert(rec); err != nil {
		t.Fatalf("InsertCert: %v", err)
	}

	got, err := d.GetCert("issuing", rec.SerialNumber)
	if err != nil {
		t.Fatalf("GetCert: %v", err)
	}
	if got.CAName != "issuing" || got.CommonName != "mysql-roundtrip.example.com" {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}

	st, err := d.GetCertStatus("issuing", rec.SerialNumber)
	if err != nil {
		t.Fatalf("GetCertStatus: %v", err)
	}
	if st.Status != "V" {
		t.Fatalf("status = %q, want V", st.Status)
	}

	if err := d.RevokeCert("issuing", rec.SerialNumber, 1); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}
	entries, err := d.GetRevokedCertEntries("issuing")
	if err != nil {
		t.Fatalf("GetRevokedCertEntries: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.SerialNumber == rec.SerialNumber {
			found = true
		}
	}
	if !found {
		t.Fatalf("revoked entry missing for %s", rec.SerialNumber)
	}
}

// TestMySQLTransferTo transfers a SQLite source into a fresh MariaDB target,
// covering the generic transferTable path on a real MySQL driver.
func TestMySQLTransferTo(t *testing.T) {
	admin := mysqlAdmin(t)
	baseDSN := mysqlAdminDSN(t)
	targetName := "pki_mysql_transfer_test"
	if _, err := admin.Exec("DROP DATABASE IF EXISTS " + targetName); err != nil {
		t.Fatalf("drop test db: %v", err)
	}
	if _, err := admin.Exec("CREATE DATABASE " + targetName); err != nil {
		t.Fatalf("create test db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS " + targetName)
	})
	dsn := baseDSN[:strings.Index(baseDSN, "/")+1] + targetName
	if idx := strings.Index(baseDSN, "?"); idx != -1 {
		dsn += baseDSN[idx:]
	}
	target, err := OpenWithDialect("", NewMySQLDialect(dsn))
	if err != nil {
		t.Fatalf("open target: %v", err)
	}
	t.Cleanup(func() { target.Close() })

	srcPath := filepath.Join(t.TempDir(), "src.db")
	src, err := Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { src.Close() })
	rec := makeTestCert(t, 777, "mysql-transfer.example.com")
	if err := src.InsertCert(rec); err != nil {
		t.Fatalf("seed source: %v", err)
	}

	if err := TransferTo(target, srcPath); err != nil {
		t.Fatalf("TransferTo: %v", err)
	}

	var cnt int
	if err := target.QueryRow("SELECT COUNT(*) FROM certificates WHERE serial_number = ?", rec.SerialNumber).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("certificates count for %s = %d, want 1", rec.SerialNumber, cnt)
	}
	// Re-entry into a non-empty target is idempotent (INSERT IGNORE path).
	if err := TransferTo(target, srcPath); err != nil {
		t.Fatalf("TransferTo re-entry: %v", err)
	}
	if err := target.QueryRow("SELECT COUNT(*) FROM certificates WHERE serial_number = ?", rec.SerialNumber).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("certificates count after re-entry = %d, want 1", cnt)
	}
}

// TestMySQLBulkInsert exercises the 999-variable chunked bulk insert path.
func TestMySQLBulkInsert(t *testing.T) {
	d := freshMySQL(t)
	const n = 2000 // > maxSQLVars/columns so it spans multiple chunks
	recs := make([]*CertRecord, 0, n)
	for i := 0; i < n; i++ {
		recs = append(recs, makeTestCert(t, int64(i+1), fmt.Sprintf("bulk-%d.example.com", i)))
	}
	inserted, err := d.BulkInsertCertRecords(recs)
	if err != nil {
		t.Fatalf("BulkInsertCertRecords: %v", err)
	}
	if inserted != n {
		t.Fatalf("inserted = %d, want %d", inserted, n)
	}
}

// TestMySQLBulkStoreDANonces verifies the R1 batch DA nonce sink dialect branch
// (INSERT IGNORE multi-row) on a real MariaDB: batch store, duplicate ignore,
// and 32-byte validation.
func TestMySQLBulkStoreDANonces(t *testing.T) {
	d := freshMySQL(t)
	const n = 50
	nonces := make([][]byte, n)
	for i := range nonces {
		nonces[i] = make([]byte, 32)
		nonces[i][0] = byte(i + 1)
	}
	stored, err := d.BulkStoreDANonces(nonces)
	if err != nil {
		t.Fatalf("BulkStoreDANonces: %v", err)
	}
	if stored != n {
		t.Fatalf("stored = %d, want %d", stored, n)
	}
	for i, nc := range nonces {
		used, err := d.IsDANonceUsed(nc)
		if err != nil {
			t.Fatalf("IsDANonceUsed %d: %v", i, err)
		}
		if !used {
			t.Fatalf("nonce %d not persisted", i)
		}
	}
	// Duplicates are ignored (replay path), not an error.
	n2, err := d.BulkStoreDANonces(nonces)
	if err != nil {
		t.Fatalf("duplicate batch: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("duplicate batch stored %d, want 0", n2)
	}
	if _, err := d.BulkStoreDANonces([][]byte{make([]byte, 16)}); err == nil {
		t.Fatal("expected 32-byte validation error")
	}
}

// TestMySQLBulkRevokeCertificates verifies the R3 single-statement bulk revoke
// dialect branch (CASE UPDATE with ? placeholders) on a real MariaDB.
func TestMySQLBulkRevokeCertificates(t *testing.T) {
	d := freshMySQL(t)
	const total = 250 // spans 2 chunks
	entries := make([]RevokeBatchEntry, total)
	for i := 0; i < total; i++ {
		serial := int64(0x2000 + i)
		rec := makeTestCert(t, serial, fmt.Sprintf("mysqlbulk%d.example.com", i))
		if err := d.InsertCert(rec); err != nil {
			t.Fatal(err)
		}
		entries[i] = RevokeBatchEntry{CA: "issuing", Serial: fmt.Sprintf("%X", serial), Reason: i % 3}
	}
	n, err := d.BulkRevokeCertificates(entries)
	if err != nil {
		t.Fatal(err)
	}
	if n != total {
		t.Fatalf("revoked = %d, want %d", n, total)
	}
	for i, en := range entries {
		rec, err := d.GetCert(en.CA, en.Serial)
		if err != nil {
			t.Fatalf("get %s: %v", en.Serial, err)
		}
		if rec.Status != "R" {
			t.Fatalf("serial %s status = %s, want R", en.Serial, rec.Status)
		}
		if rec.RevokeReason == nil || *rec.RevokeReason != i%3 {
			t.Fatalf("serial %s reason = %v, want %d", en.Serial, rec.RevokeReason, i%3)
		}
	}
	// Idempotent re-run.
	n2, err := d.BulkRevokeCertificates(entries)
	if err != nil {
		t.Fatal(err)
	}
	if n2 != 0 {
		t.Fatalf("re-run revoked %d, want 0", n2)
	}
}

// TestMySQLBulkInsertAICExtensions verifies the multi-row AIC extension insert
// path against a real MariaDB.
func TestMySQLBulkInsertAICExtensions(t *testing.T) {
	d := freshMySQL(t)
	const n = 250 // spans multiple 500-row/chunk boundary? fits one chunk, still exercises multi-row SQL
	da := `{"reason":"ROTATION"}`
	aics := make([]*AICExtension, 0, n)
	for i := 0; i < n; i++ {
		aics = append(aics, &AICExtension{
			CAName: "mysql-aic", SerialNumber: fmt.Sprintf("%04X", i),
			AgentID: fmt.Sprintf("agent-%d", i), PrincipalUID: "uid:mysql",
			CapabilitiesJSON: `["query:SELECT"]`, DelegationAuthJSON: &da,
			AICJSON: `{"version":1}`,
		})
	}
	inserted, err := d.BulkInsertAICExtensions(aics)
	if err != nil || inserted != n {
		t.Fatalf("BulkInsertAICExtensions: inserted=%d err=%v", inserted, err)
	}
	if got, err := d.CountAICExtensions("mysql-aic"); err != nil || got != n {
		t.Fatalf("CountAICExtensions = %d err=%v", got, err)
	}
	got, err := d.GetAICExtensionByCert("mysql-aic", fmt.Sprintf("%04X", n-1))
	if err != nil || got.AgentID != fmt.Sprintf("agent-%d", n-1) || got.DelegationAuthJSON == nil {
		t.Fatalf("get round-trip: %+v err=%v", got, err)
	}
}

// TestMySQLSubCATrustAnchorAICDialect covers InsertSubCA, InsertTrustAnchor and
// InsertAICExtension / UpdateAICExtension SQL on a real MariaDB dialect.
func TestMySQLSubCATrustAnchorAICDialect(t *testing.T) {
	d := freshMySQL(t)
	now := time.Now().UTC()

	sub := &SubCAMeta{
		Name: "mysql-sub", ParentCA: "root", CertDER: []byte{0x30, 0x82},
		KeyEncrypted: []byte{0x01, 0x02}, Subject: "CN=mysql-sub",
		NotBefore: now.Format(time.RFC3339), NotAfter: now.Add(24 * time.Hour).Format(time.RFC3339),
		KeyAlgorithm: "ECDSA", Fingerprint: "fp-sub", Status: "active",
		Protocol: "est", KeyUsage: "digitalSignature", MaxPathLen: 1,
	}
	if err := d.InsertSubCA(sub); err != nil {
		t.Fatalf("InsertSubCA: %v", err)
	}
	gotSub, err := d.GetSubCA("mysql-sub")
	if err != nil || gotSub.ParentCA != "root" || len(gotSub.CertDER) != 2 || len(gotSub.KeyEncrypted) != 2 {
		t.Fatalf("GetSubCA: %+v err=%v", gotSub, err)
	}

	ta := &TrustAnchor{
		Name: "mysql-ta", HashID: "mysql-hash", CertDER: []byte{0x30, 0x82},
		Subject: "CN=mysql-ta", NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		Issuer: "CN=mysql-ta", Trusted: true, Source: "test",
		SubjectO: "Org", SubjectC: "CN", KeyAlgo: "ECDSA", KeySize: 256,
		SHA1Fingerprint: "aa:bb", PathLen: 0,
	}
	if err := d.InsertTrustAnchor(ta); err != nil {
		t.Fatalf("InsertTrustAnchor: %v", err)
	}
	gotTA, err := d.GetTrustAnchor("mysql-hash")
	if err != nil || gotTA.Name != "mysql-ta" || !gotTA.Trusted || gotTA.KeyAlgo != "ECDSA" {
		t.Fatalf("GetTrustAnchor: %+v err=%v", gotTA, err)
	}

	a := makeAICExtension(t, "mysql-aic", "0001", "agent-1")
	if err := d.InsertAICExtension(a); err != nil {
		t.Fatalf("InsertAICExtension: %v", err)
	}
	a.AgentID = "agent-updated"
	a.PQCMetadataJSON = `{"pqc_policy":"pqc-required"}`
	if err := d.UpdateAICExtension(a); err != nil {
		t.Fatalf("UpdateAICExtension: %v", err)
	}
	gotAIC, err := d.GetAICExtensionByCert("mysql-aic", "0001")
	if err != nil || gotAIC.AgentID != "agent-updated" || gotAIC.PQCMetadataJSON == "" {
		t.Fatalf("GetAICExtensionByCert: %+v err=%v", gotAIC, err)
	}
}
