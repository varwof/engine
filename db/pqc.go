// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"crypto/x509"
	"encoding/asn1"
	"strings"
)

// PQC metadata helpers for engine/db.  Go's crypto/x509 does not know the
// RFC 9881 ML-DSA or RFC 10073 Composite ML-DSA OIDs yet, so parse the raw
// SubjectPublicKeyInfo and outer signature AlgorithmIdentifier directly.

var pqcSignatureNames = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",

	"1.3.6.1.5.5.7.6.37": "id-MLDSA44-RSA2048-PSS-SHA256",
	"1.3.6.1.5.5.7.6.38": "id-MLDSA44-RSA2048-PKCS15-SHA256",
	"1.3.6.1.5.5.7.6.39": "id-MLDSA44-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.40": "id-MLDSA44-ECDSA-P256-SHA256",
	"1.3.6.1.5.5.7.6.41": "id-MLDSA65-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.42": "id-MLDSA65-RSA3072-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.43": "id-MLDSA65-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.44": "id-MLDSA65-RSA4096-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.45": "id-MLDSA65-ECDSA-P256-SHA512",
	"1.3.6.1.5.5.7.6.46": "id-MLDSA65-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.47": "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"1.3.6.1.5.5.7.6.48": "id-MLDSA65-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.49": "id-MLDSA87-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.50": "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"1.3.6.1.5.5.7.6.51": "id-MLDSA87-Ed448-SHAKE256",
	"1.3.6.1.5.5.7.6.52": "id-MLDSA87-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.53": "id-MLDSA87-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.54": "id-MLDSA87-ECDSA-P521-SHA512",
}

// pqcSignatureName returns a display name for a PQC signature/key OID, or ""
// if oid is not a supported PQC OID.
func pqcSignatureName(oid asn1.ObjectIdentifier) string {
	return pqcSignatureNames[oid.String()]
}

// pqcKeyAlgoName returns the key_algo value for a PQC OID. Migration v3/v4
// widens certificates.key_algo and trust_anchors.key_algo to VARCHAR(128) so
// the exact RFC 10073 Composite ML-DSA algorithm name fits.
func pqcKeyAlgoName(name string) string {
	switch {
	case name == "ML-DSA-44" || name == "ML-DSA-65" || name == "ML-DSA-87":
		return name
	case strings.HasPrefix(name, "id-MLDSA44-"),
		strings.HasPrefix(name, "id-MLDSA65-"),
		strings.HasPrefix(name, "id-MLDSA87-"):
		return name
	default:
		return ""
	}
}

// pqcSecurityBits returns nominal security bits for key_size metadata.
func pqcSecurityBits(name string) int {
	switch {
	case strings.HasPrefix(name, "ML-DSA-44") || strings.HasPrefix(name, "id-MLDSA44-"):
		return 128
	case strings.HasPrefix(name, "ML-DSA-65") || strings.HasPrefix(name, "id-MLDSA65-"):
		return 192
	case strings.HasPrefix(name, "ML-DSA-87") || strings.HasPrefix(name, "id-MLDSA87-"):
		return 256
	default:
		return 0
	}
}

type rawSPKI struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

// certKeyInfoV12 extracts key algorithm metadata for classical and PQC
// certificates.  It returns ok=false when the public key is unknown/nil.
func certKeyInfoV12(cert *x509.Certificate) (algo string, size int, ok bool) {
	if cert == nil {
		return "Unknown", 0, false
	}
	if len(cert.RawSubjectPublicKeyInfo) > 0 {
		var spki rawSPKI
		if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
			if name := pqcSignatureName(spki.Algorithm.Algorithm); name != "" {
				return pqcKeyAlgoName(name), pqcSecurityBits(name), true
			}
		}
	}
	if cert.PublicKey == nil {
		return "Unknown", 0, false
	}
	algo, size = pubKeyInfoV12(cert.PublicKey)
	return algo, size, algo != "Unknown"
}

type rawCertOuter struct {
	TBS                asn1.RawValue
	SignatureAlgorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	SignatureValue asn1.BitString
}

// certSignatureAlgoV12 returns the certificate outer signature algorithm name,
// including PQC OIDs that crypto/x509 cannot name.
func certSignatureAlgoV12(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	if len(cert.Raw) > 0 {
		var outer rawCertOuter
		if _, err := asn1.Unmarshal(cert.Raw, &outer); err == nil {
			if name := pqcSignatureName(outer.SignatureAlgorithm.Algorithm); name != "" {
				return name
			}
			if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
				return cert.SignatureAlgorithm.String()
			}
			return outer.SignatureAlgorithm.Algorithm.String()
		}
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}
	return ""
}
