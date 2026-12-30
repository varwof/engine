// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
)

func TestPQCHelperBranches(t *testing.T) {
	if got := pqcKeyAlgoName("not-a-pqc-algo"); got != "" {
		t.Fatalf("pqcKeyAlgoName unknown = %q", got)
	}
	if got := pqcSecurityBits("id-MLDSA44-ECDSA-P256-SHA256"); got != 128 {
		t.Fatalf("pqcSecurityBits 44 = %d", got)
	}
	if got := pqcSecurityBits("ML-DSA-87"); got != 256 {
		t.Fatalf("pqcSecurityBits 87 = %d", got)
	}
	if got := pqcSecurityBits("classical"); got != 0 {
		t.Fatalf("pqcSecurityBits unknown = %d", got)
	}
	if algo, size, ok := certKeyInfoV12(nil); ok || algo != "Unknown" || size != 0 {
		t.Fatalf("nil cert key info = %q/%d/%v", algo, size, ok)
	}
	if algo, size, ok := certKeyInfoV12(&x509.Certificate{}); ok || algo != "Unknown" || size != 0 {
		t.Fatalf("empty cert key info = %q/%d/%v", algo, size, ok)
	}
	if _, _, ok := certKeyInfoV12(&x509.Certificate{RawSubjectPublicKeyInfo: []byte{0x30, 0x00}}); ok {
		t.Fatal("malformed SPKI accepted")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if algo, size, ok := certKeyInfoV12(&x509.Certificate{PublicKey: &key.PublicKey}); !ok || algo == "Unknown" || size == 0 {
		t.Fatalf("classical key info = %q/%d/%v", algo, size, ok)
	}
	if got := certSignatureAlgoV12(nil); got != "" {
		t.Fatalf("nil signature algo = %q", got)
	}
	if got := certSignatureAlgoV12(&x509.Certificate{Raw: []byte{1}, SignatureAlgorithm: x509.SHA256WithRSA}); got == "" {
		t.Fatal("classical certificate signature algo empty")
	}
	if got := certSignatureAlgoV12(&x509.Certificate{}); got != "" {
		t.Fatalf("unknown signature algo = %q", got)
	}
	type algID struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	type outer struct {
		TBS asn1.RawValue
		Alg algID
		Sig asn1.BitString
	}
	der, err := asn1.Marshal(outer{
		TBS: asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
		Alg: algID{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}},
		Sig: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := certSignatureAlgoV12(&x509.Certificate{Raw: der}); got == "" {
		t.Fatal("classical outer algorithm OID not returned")
	}
}

func TestSQLiteSynchronousOption(t *testing.T) {
	if got := (SQLiteDialect{}).OpenSuffix(); !strings.Contains(got, "synchronous(NORMAL)") {
		t.Fatalf("default suffix = %s", got)
	}
	if got := (SQLiteDialect{Synchronous: "FULL"}).OpenSuffix(); !strings.Contains(got, "synchronous(FULL)") {
		t.Fatalf("FULL suffix = %s", got)
	}
	if got := (SQLiteDialect{Synchronous: "bogus"}).OpenSuffix(); !strings.Contains(got, "synchronous(NORMAL)") {
		t.Fatalf("invalid suffix = %s", got)
	}
}

func TestFailClosedLock(t *testing.T) {
	want := errors.New("lock unavailable")
	l := &failClosedLock{err: want}
	if err := l.Lock(t.Context(), 1); !errors.Is(err, want) {
		t.Fatalf("Lock err = %v", err)
	}
	ok, err := l.TryLock(t.Context(), 1)
	if ok || !errors.Is(err, want) {
		t.Fatalf("TryLock = %v,%v", ok, err)
	}
	if err := l.Unlock(1); err != nil {
		t.Fatalf("Unlock err = %v", err)
	}
}

func TestListRBACUsersAndTokens(t *testing.T) {
	d := newTestDB(t)
	if err := d.CreateUser("alice", "hash", "salt", "admin"); err != nil {
		t.Fatal(err)
	}
	u, err := d.GetUserByUsername("alice")
	if err != nil {
		t.Fatal(err)
	}
	users, err := d.ListRBACUsers()
	if err != nil || len(users) != 1 || users[0].Username != "alice" {
		t.Fatalf("ListRBACUsers = %v, %v", users, err)
	}
	tok, err := d.CreateAPIToken(u.ID, "test token", "")
	if err != nil {
		t.Fatal(err)
	}
	all, err := d.ListAllTokenHashes()
	if err != nil || len(all) != 1 || all[0].TokenHash != TokenHash(tok.Token) {
		t.Fatalf("ListAllTokenHashes = %v, %v", all, err)
	}
	page, err := d.ListAllTokenHashesPage(1, 0)
	if err != nil || len(page) != 1 {
		t.Fatalf("ListAllTokenHashesPage = %v, %v", page, err)
	}
}
