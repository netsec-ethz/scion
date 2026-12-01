// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package algo contains the registry of the signing algorithms of the SCION
// control-plane PKI. The registry lists the algorithms that this
// implementation understands.
//
// The algorithm of a certificate is the algorithm of its subject public key.
// It is identified by the key AlgorithmIdentifier (the OID with its
// parameters, e.g., the ECDSA curve), not by the signature algorithm, which
// does not fix the ECDSA curve.
package algo

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/signed"
)

// Algorithm is a signing algorithm of the registry.
type Algorithm int

// The algorithms of the registry.
const (
	// Unknown is not part of the registry. It is never valid.
	Unknown Algorithm = iota
	// ECDSAP256 is ECDSA with the P-256 curve and SHA-256.
	ECDSAP256
	// ECDSAP384 is ECDSA with the P-384 curve and SHA-384.
	ECDSAP384
	// ECDSAP521 is ECDSA with the P-521 curve and SHA-512.
	ECDSAP521
	// MLDSA44 is pure ML-DSA-44 (FIPS 204).
	MLDSA44
)

// ValidSigningAlgorithms lists the algorithms that end hosts consider secure
// for path validation. It is a policy, and it is not the same as the
// registry: the registry lists all algorithms that are understood. Today
// both lists contain the same algorithms, but an algorithm that is added to
// the registry later is not valid for path validation automatically.
var ValidSigningAlgorithms = []Algorithm{ECDSAP256, ECDSAP384, ECDSAP521, MLDSA44}

var (
	oidPublicKeyECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidNamedCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidNamedCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidNamedCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidMLDSA44        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
)

type details struct {
	// name is the canonical name, e.g., "ECDSA-P256".
	name string
	// keyAlgorithm is the SubjectPublicKeyInfo algorithm.
	keyAlgorithm pkix.AlgorithmIdentifier
	// keyAlgorithmDER is the DER encoding of keyAlgorithm.
	keyAlgorithmDER []byte
	// x509SignatureAlgorithm is the X.509 and CMS signature algorithm.
	x509SignatureAlgorithm x509.SignatureAlgorithm
	// cmsDigest is the CMS digest algorithm.
	cmsDigest crypto.Hash
	// signatureHash is the hash that is applied to the input before signing.
	// It is zero for algorithms that sign the input directly.
	signatureHash crypto.Hash
	// signatureAlgorithm is the signature algorithm of signed messages.
	signatureAlgorithm signed.SignatureAlgorithm
}

var registry = map[Algorithm]details{
	ECDSAP256: newDetails(details{
		name:                   "ECDSA-P256",
		keyAlgorithm:           ecdsaKeyAlgorithm(oidNamedCurveP256),
		x509SignatureAlgorithm: x509.ECDSAWithSHA256,
		cmsDigest:              crypto.SHA256,
		signatureHash:          crypto.SHA256,
		signatureAlgorithm:     signed.ECDSAWithSHA256,
	}),
	ECDSAP384: newDetails(details{
		name:                   "ECDSA-P384",
		keyAlgorithm:           ecdsaKeyAlgorithm(oidNamedCurveP384),
		x509SignatureAlgorithm: x509.ECDSAWithSHA384,
		cmsDigest:              crypto.SHA384,
		signatureHash:          crypto.SHA384,
		signatureAlgorithm:     signed.ECDSAWithSHA384,
	}),
	ECDSAP521: newDetails(details{
		name:                   "ECDSA-P521",
		keyAlgorithm:           ecdsaKeyAlgorithm(oidNamedCurveP521),
		x509SignatureAlgorithm: x509.ECDSAWithSHA512,
		cmsDigest:              crypto.SHA512,
		signatureHash:          crypto.SHA512,
		signatureAlgorithm:     signed.ECDSAWithSHA512,
	}),
	MLDSA44: newDetails(details{
		name: "ML-DSA-44",
		// The parameters are absent (RFC 9881).
		keyAlgorithm:           pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44},
		x509SignatureAlgorithm: x509.MLDSA44,
		// The digest of the signed attributes is SHA-512 (RFC 9882).
		cmsDigest: crypto.SHA512,
		// Pure ML-DSA signs the input directly, without pre-hashing (RFC 9881,
		// RFC 9882).
		signatureHash:      0,
		signatureAlgorithm: signed.MLDSA44,
	}),
}

func ecdsaKeyAlgorithm(curve asn1.ObjectIdentifier) pkix.AlgorithmIdentifier {
	params, err := asn1.Marshal(curve)
	if err != nil {
		panic(err)
	}
	return pkix.AlgorithmIdentifier{
		Algorithm:  oidPublicKeyECDSA,
		Parameters: asn1.RawValue{FullBytes: params},
	}
}

func newDetails(d details) details {
	raw, err := asn1.Marshal(d.keyAlgorithm)
	if err != nil {
		panic(err)
	}
	d.keyAlgorithmDER = raw
	return d
}

// String returns the canonical name, e.g., "ECDSA-P256" or "ML-DSA-44".
func (a Algorithm) String() string {
	if d, ok := registry[a]; ok {
		return d.name
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(a))
}

// ToolName returns the lowercase name that the tools use, e.g., "ecdsa-p256"
// or "ml-dsa-44".
func (a Algorithm) ToolName() string {
	return strings.ToLower(a.String())
}

// KeyAlgorithm returns the AlgorithmIdentifier of the subject public key, as
// in SubjectPublicKeyInfo. Its DER encoding (asn1.Marshal) is the one that
// x509.MarshalPKIXPublicKey produces. The zero value is returned for unknown
// algorithms.
func (a Algorithm) KeyAlgorithm() pkix.AlgorithmIdentifier {
	ai := registry[a].keyAlgorithm
	ai.Parameters.FullBytes = bytes.Clone(ai.Parameters.FullBytes)
	return ai
}

// X509SignatureAlgorithm returns the signature algorithm for X.509
// certificates and CMS signatures.
func (a Algorithm) X509SignatureAlgorithm() x509.SignatureAlgorithm {
	return registry[a].x509SignatureAlgorithm
}

// CMSDigest returns the CMS digest algorithm.
func (a Algorithm) CMSDigest() crypto.Hash {
	return registry[a].cmsDigest
}

// SignatureHash returns the hash that is applied to the input before signing,
// or zero if the algorithm signs the input directly (ML-DSA). It is meant as
// the opts argument of crypto.SignMessage, which hashes the input only if the
// hash is not zero. This is the same approach as in crypto/x509.
func (a Algorithm) SignatureHash() crypto.Hash {
	return registry[a].signatureHash
}

// SignatureAlgorithm returns the signature algorithm for signed messages.
func (a Algorithm) SignatureAlgorithm() signed.SignatureAlgorithm {
	return registry[a].signatureAlgorithm
}

// FromName returns the algorithm with the given name. The name is matched
// case-insensitively, i.e., both "ECDSA-P256" and "ecdsa-p256" are accepted.
func FromName(name string) (Algorithm, error) {
	for a, d := range registry {
		if strings.EqualFold(d.name, name) {
			return a, nil
		}
	}
	return Unknown, serrors.New("unknown signing algorithm", "name", name)
}

// FromSignatureAlgorithm returns the algorithm for the signature algorithm of
// a signed message header. The mapping is one to one: each algorithm has its
// own signature algorithm (P-256 with SHA-256, P-384 with SHA-384, P-521 with
// SHA-512, ML-DSA-44).
func FromSignatureAlgorithm(sa signed.SignatureAlgorithm) (Algorithm, error) {
	for a, d := range registry {
		if d.signatureAlgorithm == sa {
			return a, nil
		}
	}
	return Unknown, serrors.New("unknown signing algorithm", "signature_algorithm", sa)
}

// FromPublicKey returns the algorithm of the public key.
func FromPublicKey(pub crypto.PublicKey) (Algorithm, error) {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		switch p.Curve {
		case elliptic.P256():
			return ECDSAP256, nil
		case elliptic.P384():
			return ECDSAP384, nil
		case elliptic.P521():
			return ECDSAP521, nil
		}
		return Unknown, serrors.New("unsupported ECDSA curve", "curve", p.Curve)
	case *mldsa.PublicKey:
		if p.Parameters() == mldsa.MLDSA44() {
			return MLDSA44, nil
		}
		return Unknown, serrors.New("unsupported ML-DSA parameter set",
			"public_key_size", p.Parameters().PublicKeySize())
	}
	return Unknown, serrors.New("unsupported public key algorithm",
		"type", fmt.Sprintf("%T", pub))
}

// FromCertificate returns the algorithm of the certificate, which is the
// algorithm of its subject public key.
func FromCertificate(cert *x509.Certificate) (Algorithm, error) {
	if cert == nil {
		return Unknown, serrors.New("certificate must not be nil")
	}
	if cert.PublicKey == nil {
		return Unknown, serrors.New("unknown public key algorithm",
			"algorithm", cert.PublicKeyAlgorithm)
	}
	return FromPublicKey(cert.PublicKey)
}

// FromKeyAlgorithm returns the algorithm for the AlgorithmIdentifier of a
// subject public key. The AlgorithmIdentifier must be DER-equal to the one of
// the registry, including the parameters.
func FromKeyAlgorithm(ai pkix.AlgorithmIdentifier) (Algorithm, error) {
	raw, err := asn1.Marshal(ai)
	if err != nil {
		return Unknown, serrors.Wrap("encoding algorithm identifier", err)
	}
	for a, d := range registry {
		if bytes.Equal(d.keyAlgorithmDER, raw) {
			return a, nil
		}
	}
	return Unknown, serrors.New("unknown signing algorithm", "oid", ai.Algorithm)
}
