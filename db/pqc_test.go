// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestPQCCertKeyInfoAndSignatureName(t *testing.T) {
	mldsa65 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	comp := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}

	type spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	mustMarshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cases := []struct {
		name     string
		oid      asn1.ObjectIdentifier
		wantAlgo string
		wantSize int
	}{
		{"ML-DSA-65", mldsa65, "ML-DSA-65", 192},
		{"Composite", comp, "id-MLDSA65-ECDSA-P256-SHA512", 192},
	}
	for _, tc := range cases {
		var s spki
		s.Algorithm.Algorithm = tc.oid
		s.PublicKey = asn1.BitString{Bytes: make([]byte, 32), BitLength: 32 * 8}
		cert := &x509.Certificate{RawSubjectPublicKeyInfo: mustMarshal(s)}
		gotAlgo, gotSize, ok := certKeyInfoV12(cert)
		if !ok || gotAlgo != tc.wantAlgo || gotSize != tc.wantSize {
			t.Fatalf("%s: got %q/%d ok=%v, want %q/%d", tc.name, gotAlgo, gotSize, ok, tc.wantAlgo, tc.wantSize)
		}
	}

	// Outer certificate signature algorithm: the GO x509 parser leaves
	// SignatureAlgorithm unknown for RFC 9881 / RFC 10073 OIDs.
	type algID struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	type outer struct {
		TBS asn1.RawValue
		Alg algID
		Sig asn1.BitString
	}
	for _, tc := range []struct {
		oid  asn1.ObjectIdentifier
		want string
	}{
		{mldsa65, "ML-DSA-65"},
		{comp, "id-MLDSA65-ECDSA-P256-SHA512"},
	} {
		der := mustMarshal(outer{
			TBS: asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
			Alg: algID{Algorithm: tc.oid},
			Sig: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
		})
		cert := &x509.Certificate{Raw: der}
		if got := certSignatureAlgoV12(cert); got != tc.want {
			t.Fatalf("signature algorithm = %q, want %q", got, tc.want)
		}

	}
}

func TestAICExtensionPQCMetadataRoundTrip(t *testing.T) {
	d := newTestDB(t)
	meta := `{"da_signature_algorithm":"ML-DSA-65","da_version":2,"pqc_policy":"pqc-required"}`
	ext := &AICExtension{
		CAName: "pqc-ca", SerialNumber: "A1", AgentID: "agent-pqc",
		PrincipalUID: "realm:alice:hash", CapabilitiesJSON: "[]",
		AICJSON: "{}", PQCMetadataJSON: meta,
	}
	if err := d.InsertAICExtension(ext); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetAICExtensionByCert("pqc-ca", "A1")
	if err != nil {
		t.Fatal(err)
	}
	if got.PQCMetadataJSON != meta {
		t.Fatalf("pqc metadata = %q, want %q", got.PQCMetadataJSON, meta)
	}
	other := &AICExtension{
		CAName: "pqc-ca", SerialNumber: "A2", AgentID: "agent-legacy",
		PrincipalUID: "realm:bob:hash", CapabilitiesJSON: "[]", AICJSON: "{}",
		PQCMetadataJSON: `{"da_signature_algorithm":"ECDSA-SHA256","da_version":2,"pqc_policy":"legacy-classical"}`,
	}
	if err := d.InsertAICExtension(other); err != nil {
		t.Fatal(err)
	}
	exts, total, err := d.ListAICExtensionsFiltered("pqc-ca", "pqc-required", "", 10, 0)
	if err != nil || total != 1 || len(exts) != 1 || exts[0].SerialNumber != "A1" {
		t.Fatalf("filtered policy: total=%d exts=%v err=%v", total, exts, err)
	}
	exts, total, err = d.ListAICExtensionsFiltered("pqc-ca", "", "ECDSA-SHA256", 10, 0)
	if err != nil || total != 1 || len(exts) != 1 || exts[0].SerialNumber != "A2" {
		t.Fatalf("filtered algorithm: total=%d exts=%v err=%v", total, exts, err)
	}
}
