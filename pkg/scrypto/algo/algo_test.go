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

package algo_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/algo"
	"github.com/scionproto/scion/pkg/scrypto/signed"
)

// TestRegistry checks every registry algorithm against an independent source:
//   - the getters return the expected names, X.509 signature algorithm, CMS
//     digest, signature hash and signed message signature algorithm;
//   - each lookup (by name in both cases, by signature algorithm, by public
//     key, by key AlgorithmIdentifier and by certificate) returns the algorithm;
//   - the key AlgorithmIdentifier is DER-equal to the one that crypto/x509
//     writes in the SubjectPublicKeyInfo of a generated key;
//   - crypto/x509 signs a self-signed certificate with the registry's X.509
//     signature algorithm;
//   - crypto.SignMessage with SignatureHash gives a signature that the
//     certificate verifies with the X.509 signature algorithm.
func TestRegistry(t *testing.T) {
	testCases := map[algo.Algorithm]struct {
		Key                    func(t *testing.T) crypto.Signer
		Name                   string
		ToolName               string
		X509SignatureAlgorithm x509.SignatureAlgorithm
		CMSDigest              crypto.Hash
		SignatureHash          crypto.Hash
		SignatureAlgorithm     signed.SignatureAlgorithm
	}{
		algo.ECDSAP256: {
			Key:                    ecdsaKey(elliptic.P256()),
			Name:                   "ECDSA-P256",
			ToolName:               "ecdsa-p256",
			X509SignatureAlgorithm: x509.ECDSAWithSHA256,
			CMSDigest:              crypto.SHA256,
			SignatureHash:          crypto.SHA256,
			SignatureAlgorithm:     signed.ECDSAWithSHA256,
		},
		algo.ECDSAP384: {
			Key:                    ecdsaKey(elliptic.P384()),
			Name:                   "ECDSA-P384",
			ToolName:               "ecdsa-p384",
			X509SignatureAlgorithm: x509.ECDSAWithSHA384,
			CMSDigest:              crypto.SHA384,
			SignatureHash:          crypto.SHA384,
			SignatureAlgorithm:     signed.ECDSAWithSHA384,
		},
		algo.ECDSAP521: {
			Key:                    ecdsaKey(elliptic.P521()),
			Name:                   "ECDSA-P521",
			ToolName:               "ecdsa-p521",
			X509SignatureAlgorithm: x509.ECDSAWithSHA512,
			CMSDigest:              crypto.SHA512,
			SignatureHash:          crypto.SHA512,
			SignatureAlgorithm:     signed.ECDSAWithSHA512,
		},
		algo.MLDSA44: {
			Key:                    mldsaKey(mldsa.MLDSA44()),
			Name:                   "ML-DSA-44",
			ToolName:               "ml-dsa-44",
			X509SignatureAlgorithm: x509.MLDSA44,
			CMSDigest:              crypto.SHA512,
			SignatureHash:          0,
			SignatureAlgorithm:     signed.MLDSA44,
		},
	}
	for a, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.Name, a.String())
			assert.Equal(t, tc.ToolName, a.ToolName())
			assert.Equal(t, tc.X509SignatureAlgorithm, a.X509SignatureAlgorithm())
			assert.Equal(t, tc.CMSDigest, a.CMSDigest())
			assert.Equal(t, tc.SignatureHash, a.SignatureHash())
			assert.Equal(t, tc.SignatureAlgorithm, a.SignatureAlgorithm())

			for _, name := range []string{tc.Name, tc.ToolName} {
				got, err := algo.FromName(name)
				require.NoError(t, err)
				assert.Equal(t, a, got)
			}
			got, err := algo.FromSignatureAlgorithm(tc.SignatureAlgorithm)
			require.NoError(t, err)
			assert.Equal(t, a, got)

			key := tc.Key(t)
			got, err = algo.FromPublicKey(key.Public())
			require.NoError(t, err)
			assert.Equal(t, a, got)

			// The key AlgorithmIdentifier is DER-equal to the one in the
			// SubjectPublicKeyInfo that the x509 package produces.
			rawSPKI, err := x509.MarshalPKIXPublicKey(key.Public())
			require.NoError(t, err)
			var spki struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}
			rest, err := asn1.Unmarshal(rawSPKI, &spki)
			require.NoError(t, err)
			require.Empty(t, rest)
			expected, err := asn1.Marshal(spki.Algorithm)
			require.NoError(t, err)
			actual, err := asn1.Marshal(a.KeyAlgorithm())
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
			got, err = algo.FromKeyAlgorithm(spki.Algorithm)
			require.NoError(t, err)
			assert.Equal(t, a, got)

			// A self-signed certificate uses the X.509 signature algorithm
			// of the registry.
			cert := selfSignedCert(t, key)
			assert.Equal(t, tc.X509SignatureAlgorithm, cert.SignatureAlgorithm)
			got, err = algo.FromCertificate(cert)
			require.NoError(t, err)
			assert.Equal(t, a, got)

			// crypto.SignMessage with SignatureHash produces a signature
			// that verifies with the X.509 signature algorithm, for every
			// algorithm: pre-hashed for ECDSA, direct for ML-DSA.
			msg := []byte("signed attributes")
			sig, err := crypto.SignMessage(key, rand.Reader, msg, a.SignatureHash())
			require.NoError(t, err)
			require.NoError(t, cert.CheckSignature(a.X509SignatureAlgorithm(), msg, sig))
		})
	}
}

// TestLookupErrors checks that the lookups reject everything that is not in the
// registry: non-canonical or empty names, an unknown signature algorithm,
// unsupported keys (Ed25519, ML-DSA-65), a nil certificate or one without a
// parsed key, and AlgorithmIdentifiers whose parameters differ from the
// registry (ML-DSA with NULL parameters, ECDSA without a curve). It also checks
// the name of Unknown.
func TestLookupErrors(t *testing.T) {
	_, err := algo.FromName("ECDSA P-256")
	assert.Error(t, err)
	_, err = algo.FromName("")
	assert.Error(t, err)

	_, err = algo.FromSignatureAlgorithm(signed.UnknownSignatureAlgorithm)
	assert.Error(t, err)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = algo.FromPublicKey(edPub)
	assert.Error(t, err)
	_, err = algo.FromPublicKey(mldsaKey(mldsa.MLDSA65())(t).Public())
	assert.Error(t, err)

	_, err = algo.FromCertificate(nil)
	assert.Error(t, err)
	_, err = algo.FromCertificate(&x509.Certificate{})
	assert.Error(t, err)

	// ML-DSA with NULL parameters is not the registry identifier.
	ai := algo.MLDSA44.KeyAlgorithm()
	ai.Parameters = asn1.NullRawValue
	_, err = algo.FromKeyAlgorithm(ai)
	assert.Error(t, err)
	// ECDSA without the curve is not a registry identifier.
	ai = algo.ECDSAP256.KeyAlgorithm()
	ai.Parameters = asn1.RawValue{}
	_, err = algo.FromKeyAlgorithm(ai)
	assert.Error(t, err)

	assert.Equal(t, "UNKNOWN(0)", algo.Unknown.String())
}

// TestValidSigningAlgorithms checks that the algorithms valid for path
// validation are all four registry algorithms, in this order.
func TestValidSigningAlgorithms(t *testing.T) {
	assert.Equal(t,
		[]algo.Algorithm{algo.ECDSAP256, algo.ECDSAP384, algo.ECDSAP521, algo.MLDSA44},
		algo.ValidSigningAlgorithms,
	)
}

func ecdsaKey(curve elliptic.Curve) func(t *testing.T) crypto.Signer {
	return func(t *testing.T) crypto.Signer {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		return priv
	}
}

func mldsaKey(params mldsa.Parameters) func(t *testing.T) crypto.Signer {
	return func(t *testing.T) crypto.Signer {
		priv, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		return priv
	}
}

func selfSignedCert(t *testing.T, key crypto.Signer) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	return cert
}
