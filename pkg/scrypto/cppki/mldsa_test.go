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

package cppki_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cms/protocol"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

type mldsaCert struct {
	Cert *x509.Certificate
	Key  *mldsa.PrivateKey
}

// newMLDSACert re-issues the certificate in the given testdata file with a
// fresh ML-DSA key. If issuer is nil, the certificate is self-signed.
func newMLDSACert(
	t *testing.T,
	file string,
	params mldsa.Parameters,
	issuer *mldsaCert,
) mldsaCert {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	skid, err := cppki.SubjectKeyID(priv.Public())
	require.NoError(t, err)

	tmpl := loadCert(t, file)
	tmpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.SubjectKeyId = skid
	tmpl.PublicKey = priv.Public()
	parent, signer := tmpl, priv
	if issuer != nil {
		tmpl.AuthorityKeyId = issuer.Cert.SubjectKeyId
		parent, signer = issuer.Cert, issuer.Key
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, parent, priv.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	return mldsaCert{Cert: cert, Key: priv}
}

type mldsaPKI struct {
	Sensitive, Regular, Root, CA, AS mldsaCert
}

func newMLDSAPKI(t *testing.T, params mldsa.Parameters) mldsaPKI {
	t.Helper()
	var pki mldsaPKI
	pki.Sensitive = newMLDSACert(t, "./testdata/sensitive-voting.crt", params, nil)
	pki.Regular = newMLDSACert(t, "./testdata/regular-voting.crt", params, nil)
	pki.Root = newMLDSACert(t, "./testdata/cp-root.crt", params, nil)
	pki.CA = newMLDSACert(t, "./testdata/cp-ca.crt", params, &pki.Root)
	pki.AS = newMLDSACert(t, "./testdata/cp-as.crt", params, &pki.CA)
	return pki
}

// TestMLDSAValidateCert checks that ML-DSA-44 versions of the five certificate
// types (sensitive and regular voting, root, CA and AS) pass the type-specific
// validation and ValidateCert, which also detects their type, and that the AS
// and CA certificates pass ValidateChain. It also checks that a root with
// ML-DSA-65 is rejected.
func TestMLDSAValidateCert(t *testing.T) {
	pki := newMLDSAPKI(t, mldsa.MLDSA44())
	testCases := map[string]struct {
		Cert     mldsaCert
		Validate func(*x509.Certificate) error
		Type     cppki.CertType
	}{
		"sensitive": {pki.Sensitive, cppki.ValidateSensitive, cppki.Sensitive},
		"regular":   {pki.Regular, cppki.ValidateRegular, cppki.Regular},
		"root":      {pki.Root, cppki.ValidateRoot, cppki.Root},
		"ca":        {pki.CA, cppki.ValidateCA, cppki.CA},
		"as":        {pki.AS, cppki.ValidateAS, cppki.AS},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			cert := tc.Cert.Cert
			assert.Equal(t, x509.MLDSA44, cert.SignatureAlgorithm)
			assert.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
			assert.NoError(t, tc.Validate(cert))
			ct, err := cppki.ValidateCert(cert)
			assert.NoError(t, err)
			assert.Equal(t, tc.Type, ct)
		})
	}
	assert.NoError(t, cppki.ValidateChain([]*x509.Certificate{pki.AS.Cert, pki.CA.Cert}))

	t.Run("ml-dsa-65 not accepted", func(t *testing.T) {
		root := newMLDSACert(t, "./testdata/cp-root.crt", mldsa.MLDSA65(), nil)
		assert.Equal(t, x509.MLDSA65, root.Cert.SignatureAlgorithm)
		assert.Error(t, cppki.ValidateRoot(root.Cert))
	})
}

// TestMLDSACAPolicyCreateChain checks that a CA with an ML-DSA-44 key issues an
// ML-DSA-44 AS certificate for an ML-DSA-44 CSR: signed by the CA, with the
// subject and authority key IDs set. ForceECDSAWithSHA512 must have no effect
// on an ML-DSA-44 CA, because it applies only to ECDSA keys.
func TestMLDSACAPolicyCreateChain(t *testing.T) {
	pki := newMLDSAPKI(t, mldsa.MLDSA44())
	asKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	csr := &x509.CertificateRequest{
		Subject:   pki.AS.Cert.Subject,
		PublicKey: asKey.Public(),
	}
	for _, force := range []bool{false, true} {
		ca := cppki.CAPolicy{
			Validity:             time.Hour,
			Certificate:          pki.CA.Cert,
			Signer:               pki.CA.Key,
			CurrentTime:          pki.CA.Cert.NotBefore,
			ForceECDSAWithSHA512: force,
		}
		chain, err := ca.CreateChain(csr)
		require.NoError(t, err)
		assert.Equal(t, x509.MLDSA44, chain[0].SignatureAlgorithm)
		assert.NoError(t, chain[0].CheckSignatureFrom(pki.CA.Cert))
		skid, err := cppki.SubjectKeyID(asKey.Public())
		require.NoError(t, err)
		assert.Equal(t, skid, chain[0].SubjectKeyId)
		assert.Equal(t, pki.CA.Cert.SubjectKeyId, chain[0].AuthorityKeyId)
	}
}

// TestMLDSATRC checks that a v1 TRC with ML-DSA-44 voting and root certificates
// can be signed and verified, and that an ML-DSA-44 chain verifies against it.
func TestMLDSATRC(t *testing.T) {
	pki := newMLDSAPKI(t, mldsa.MLDSA44())
	trc := cppki.TRC{
		Version: 1,
		ID:      cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
		Validity: cppki.Validity{
			NotBefore: pki.Root.Cert.NotBefore.Add(time.Hour),
			NotAfter:  pki.Root.Cert.NotAfter.Add(-time.Hour),
		},
		Quorum:            1,
		CoreASes:          []addr.AS{a110, a120},
		AuthoritativeASes: []addr.AS{a110},
		Description:       "ML-DSA-44 base TRC",
		Certificates: []*x509.Certificate{
			pki.Sensitive.Cert,
			pki.Regular.Cert,
			pki.Root.Cert,
		},
	}
	require.NoError(t, trc.Validate())
	raw, err := trc.Encode()
	require.NoError(t, err)
	trc.Raw = raw

	eci, err := protocol.NewDataEncapsulatedContentInfo(raw)
	require.NoError(t, err)
	sd, err := protocol.NewSignedData(eci)
	require.NoError(t, err)
	for _, voter := range []mldsaCert{pki.Sensitive, pki.Regular} {
		err := sd.AddSignerInfo([]*x509.Certificate{voter.Cert}, voter.Key)
		require.NoError(t, err)
	}
	signed := cppki.SignedTRC{TRC: trc, SignerInfos: sd.SignerInfos}
	packed, err := signed.Encode()
	require.NoError(t, err)

	decoded, err := cppki.DecodeSignedTRC(packed)
	require.NoError(t, err)
	assert.NoError(t, decoded.Verify(nil))

	forged := decoded
	forged.SignerInfos = forgeSig(decoded.SignerInfos, pki.Regular.Cert)
	assert.Error(t, forged.Verify(nil))

	chain := []*x509.Certificate{pki.AS.Cert, pki.CA.Cert}
	opts := cppki.VerifyOptions{
		TRC:         []*cppki.TRC{&decoded.TRC},
		CurrentTime: trc.Validity.NotBefore.Add(time.Hour),
	}
	assert.NoError(t, cppki.VerifyChain(chain, opts))

	// A chain from a different ML-DSA-44 root must not verify.
	other := newMLDSAPKI(t, mldsa.MLDSA44())
	chain = []*x509.Certificate{other.AS.Cert, other.CA.Cert}
	assert.Error(t, cppki.VerifyChain(chain, opts))
}
