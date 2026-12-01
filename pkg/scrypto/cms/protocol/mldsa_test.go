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

package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/cms/oid"
)

func newMLDSACert(t *testing.T, params mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ML-DSA test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	return priv, cert
}

// TestSignerInfoMLDSA44 checks that ML-DSA-44 signer infos are created as
// specified in RFC 9882 and that they verify after encoding and parsing.
func TestSignerInfoMLDSA44(t *testing.T) {
	priv, cert := newMLDSACert(t, mldsa.MLDSA44())
	msg := []byte("hello, post-quantum world!")

	eci, err := NewDataEncapsulatedContentInfo(msg)
	require.NoError(t, err)
	sd, err := NewSignedData(eci)
	require.NoError(t, err)
	require.NoError(t, sd.AddSignerInfo([]*x509.Certificate{cert}, priv))
	der, err := sd.ContentInfoDER()
	require.NoError(t, err)

	ci, err := ParseContentInfo(der)
	require.NoError(t, err)
	parsed, err := ci.SignedDataContent()
	require.NoError(t, err)
	require.Len(t, parsed.SignerInfos, 1)
	si := parsed.SignerInfos[0]

	// Algorithm identifiers (RFC 9882, Section 3).
	assert.Equal(t, oid.SignatureAlgorithmMLDSA44, si.SignatureAlgorithm.Algorithm)
	assert.Empty(t, si.SignatureAlgorithm.Parameters.FullBytes,
		"signature algorithm parameters must be absent")
	assert.Equal(t, oid.DigestAlgorithmSHA512, si.DigestAlgorithm.Algorithm)
	require.Len(t, parsed.DigestAlgorithms, 1)
	assert.Equal(t, oid.DigestAlgorithmSHA512, parsed.DigestAlgorithms[0].Algorithm)
	assert.Equal(t, x509.MLDSA44, si.X509SignatureAlgorithm())

	// Message digest attribute.
	hash, err := si.Hash()
	require.NoError(t, err)
	md := hash.New()
	md.Write(msg)
	attrDigest, err := si.GetMessageDigestAttribute()
	require.NoError(t, err)
	expected := sha512.Sum512(msg)
	assert.Equal(t, expected[:], attrDigest)
	assert.Equal(t, md.Sum(nil), attrDigest)

	// Signature verification, as done by the TRC and the renewal verifiers.
	input, err := si.SignedAttrs.MarshaledForVerifying()
	require.NoError(t, err)
	assert.NoError(t, cert.CheckSignature(si.X509SignatureAlgorithm(), input, si.Signature))
	// Pure ML-DSA with the empty context over the DER encoded signed attributes.
	assert.NoError(t, mldsa.Verify(priv.PublicKey(), input, si.Signature, nil))
	ctx := &mldsa.Options{Context: "scion"}
	assert.Error(t, mldsa.Verify(priv.PublicKey(), input, si.Signature, ctx),
		"signature must not verify with a non-empty context")

	// Tampered signature.
	forged := bytes.Clone(si.Signature)
	forged[0] ^= 0xff
	assert.Error(t, cert.CheckSignature(si.X509SignatureAlgorithm(), input, forged),
		"forged signature verified")
}

// TestSignerInfoMLDSAUnsupported checks that only ML-DSA-44 is supported.
func TestSignerInfoMLDSAUnsupported(t *testing.T) {
	priv, cert := newMLDSACert(t, mldsa.MLDSA65())
	eci, err := NewDataEncapsulatedContentInfo([]byte("hello"))
	require.NoError(t, err)
	sd, err := NewSignedData(eci)
	require.NoError(t, err)
	assert.Error(t, sd.AddSignerInfo([]*x509.Certificate{cert}, priv),
		"ML-DSA-65 signer info must not be created")
}
