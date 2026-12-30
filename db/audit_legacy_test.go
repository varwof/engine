// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"testing"
)

func TestVerifyAuditChainSnapshotEmpty(t *testing.T) {
	d := newTestDB(t)
	snap, err := d.VerifyAuditChainSnapshot()
	if err != nil {
		t.Fatalf("snapshot empty: %v", err)
	}
	if snap.ID != 0 || snap.Timestamp != "" || snap.Hash != "" || snap.Count != 0 {
		t.Fatalf("unexpected empty snapshot: %+v", snap)
	}
}

func TestVerifyAuditChainLegacyThenNew(t *testing.T) {
	d := newTestDB(t)
	// Insert two legacy rows using the 5-field hash format.
	ts := "2026-09-12 07:30:41"
	h1 := hashAuditEntryLegacy("", ts, "u", "cert_issue", "detail1")
	if _, err := d.Exec("INSERT INTO audit_log (timestamp, username, remote_addr, method, path, action, detail, entry_hash, prev_hash) VALUES (?,?,?,?,?,?,?,?,?)",
		ts, "u", "127.0.0.1:1", "POST", "/a", "cert_issue", "detail1", h1, ""); err != nil {
		t.Fatal(err)
	}
	h2 := hashAuditEntryLegacy(h1, ts, "u", "cert_revoke", "detail2")
	if _, err := d.Exec("INSERT INTO audit_log (timestamp, username, remote_addr, method, path, action, detail, entry_hash, prev_hash) VALUES (?,?,?,?,?,?,?,?,?)",
		ts, "u", "127.0.0.1:1", "POST", "/b", "cert_revoke", "detail2", h2, h1); err != nil {
		t.Fatal(err)
	}
	// New writes use the current 8-field format and extend the legacy tail.
	if err := d.LogAudit("u", "127.0.0.1:2", "POST", "/c", "cert_issue", "detail3"); err != nil {
		t.Fatal(err)
	}
	n, err := d.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain mixed legacy/new: %v", err)
	}
	if n != 3 {
		t.Fatalf("entries = %d, want 3", n)
	}
	id, ts, hash, count, err := d.AuditChainHead()
	if err != nil || id != 3 || ts == "" || hash == "" || count != 3 {
		t.Fatalf("AuditChainHead = %d %q %q %d err=%v", id, ts, hash, count, err)
	}
	snap, err := d.VerifyAuditChainSnapshot()
	if err != nil || snap.ID != 3 || snap.Timestamp != ts || snap.Hash != hash || snap.Count != 3 {
		t.Fatalf("VerifyAuditChainSnapshot = %+v err=%v", snap, err)
	}
	// Tampering with a legacy row must still be detected.
	if _, err := d.Exec("UPDATE audit_log SET detail='tampered' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.VerifyAuditChain(); err == nil {
		t.Fatal("tampered legacy audit row accepted")
	}
	if _, err := d.VerifyAuditChainSnapshot(); err == nil {
		t.Fatal("tampered legacy audit row accepted by snapshot")
	}
}
