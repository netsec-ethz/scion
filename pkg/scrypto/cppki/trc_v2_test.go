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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/algo"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

// The DER encodings of OIDs that turn an ECDSA P-256 certificate into one with
// an unknown key and signature algorithm. The replacements have the same
// length, so that the certificate stays well-formed.
var (
	oidECPublicKeyDER   = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	oidUnknownKeyDER    = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x7f}
	oidECDSAWithSHA256  = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	oidUnknownSignature = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x7f}
)

var testSerial atomic.Int64

// newTestKey generates a key of the algorithm. For algo.Unknown, it generates
// an ECDSA P-256 key, which newTestCert disguises as an unknown algorithm.
func newTestKey(t *testing.T, a algo.Algorithm) crypto.Signer {
	t.Helper()
	switch a {
	case algo.MLDSA44:
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		return key
	case algo.ECDSAP256, algo.Unknown:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	default:
		require.FailNow(t, "unsupported test algorithm", "algorithm: %s", a)
		return nil
	}
}

// newTestCert issues a self-signed certificate from the template in the
// testdata file, with a new key of the algorithm and, if cn is not empty, that
// common name. For algo.Unknown, the certificate has an unknown key and
// signature algorithm; its signature is not valid.
func newTestCert(
	t *testing.T,
	file string,
	cn string,
	a algo.Algorithm,
) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key := newTestKey(t, a)
	skid, err := cppki.SubjectKeyID(key.Public())
	require.NoError(t, err)

	tmpl := loadCert(t, file)
	if cn != "" {
		// ExtraNames override the standard attributes, and keep the
		// non-standard ones such as the ISD-AS.
		names := slices.Clone(tmpl.Subject.Names)
		for i := range names {
			if names[i].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
				names[i].Value = cn
			}
		}
		tmpl.Subject.ExtraNames = names
		tmpl.RawSubject = nil
	}
	tmpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano() + testSerial.Add(1))
	tmpl.SubjectKeyId = skid
	tmpl.AuthorityKeyId = nil
	tmpl.PublicKey = key.Public()
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	if a == algo.Unknown {
		raw = bytes.ReplaceAll(raw, oidECPublicKeyDER, oidUnknownKeyDER)
		raw = bytes.ReplaceAll(raw, oidECDSAWithSHA256, oidUnknownSignature)
	}
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	return cert, key
}

// unknownTRCAlgorithm returns the TRC entry of the unknown algorithm of
// newTestCert.
func unknownTRCAlgorithm(t *testing.T) cppki.TRCSignatureAlgorithm {
	t.Helper()
	cert, _ := newTestCert(t, "./testdata/cp-root.crt", "", algo.Unknown)
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	_, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	require.NoError(t, err)
	return cppki.TRCSignatureAlgorithm{
		Name:            "FUTURE-ALGORITHM",
		RawKeyAlgorithm: spki.Algorithm.FullBytes,
		Algorithm:       algo.Unknown,
	}
}

// trcAlgorithms returns the TRC entries of the algorithms.
func trcAlgorithms(t *testing.T, algs ...algo.Algorithm) []cppki.TRCSignatureAlgorithm {
	t.Helper()
	entries := make([]cppki.TRCSignatureAlgorithm, 0, len(algs))
	for _, a := range algs {
		if a == algo.Unknown {
			entries = append(entries, unknownTRCAlgorithm(t))
			continue
		}
		entry, err := cppki.NewTRCSignatureAlgorithm(a)
		require.NoError(t, err)
		entries = append(entries, entry)
	}
	return entries
}

// newV2BaseTRC returns a valid v2 base TRC with the algorithms. Each voter
// has a sensitive and a regular voting certificate per algorithm, with the
// voter as common name. There is one root certificate for each algorithm,
// all with the same subject. The keys of all certificates are returned.
func newV2BaseTRC(
	t *testing.T,
	algs []algo.Algorithm,
	voters ...string,
) (*cppki.TRC, map[*x509.Certificate]crypto.Signer) {
	t.Helper()
	keys := map[*x509.Certificate]crypto.Signer{}
	var certs []*x509.Certificate
	add := func(file, cn string, a algo.Algorithm) {
		cert, key := newTestCert(t, file, cn, a)
		certs = append(certs, cert)
		keys[cert] = key
	}
	for _, voter := range voters {
		for _, a := range algs {
			add("./testdata/sensitive-voting.crt", voter, a)
			add("./testdata/regular-voting.crt", voter, a)
		}
	}
	for _, a := range algs {
		add("./testdata/cp-root.crt", "", a)
	}
	validity := loadCert(t, "./testdata/regular-voting.crt")
	return &cppki.TRC{
		Version: 2,
		ID: cppki.TRCID{
			ISD:    1,
			Base:   1,
			Serial: 1,
		},
		Validity: cppki.Validity{
			NotBefore: validity.NotBefore.Add(time.Hour),
			NotAfter:  validity.NotAfter.Add(-time.Hour),
		},
		Votes:               [][]int{},
		Quorum:              1,
		CoreASes:            []addr.AS{a110, a120},
		AuthoritativeASes:   []addr.AS{a110},
		Description:         "This is a v2 base TRC",
		Certificates:        certs,
		SignatureAlgorithms: trcAlgorithms(t, algs...),
	}, keys
}

// certIndex returns the index of the first certificate in the TRC that
// matches.
func certIndex(
	t *testing.T,
	trc *cppki.TRC,
	match func(cert *x509.Certificate, ct cppki.CertType) bool,
) int {
	t.Helper()
	idx := slices.IndexFunc(trc.Certificates, func(cert *x509.Certificate) bool {
		ct, err := cppki.ValidateCert(cert)
		if err != nil {
			// Certificates of unknown algorithms fail the signature
			// algorithm check; they are identified by their EKU instead.
			ct = certTypeFromEKU(cert)
		}
		return match(cert, ct)
	})
	require.GreaterOrEqual(t, idx, 0, "no matching certificate")
	return idx
}

func certTypeFromEKU(cert *x509.Certificate) cppki.CertType {
	for _, eku := range cert.UnknownExtKeyUsage {
		switch {
		case eku.Equal(cppki.OIDExtKeyUsageSensitive):
			return cppki.Sensitive
		case eku.Equal(cppki.OIDExtKeyUsageRegular):
			return cppki.Regular
		case eku.Equal(cppki.OIDExtKeyUsageRoot):
			return cppki.Root
		}
	}
	return cppki.Invalid
}

// isVotingCert matches the voting certificate of the voter, type and key
// algorithm (a nil public key stands for the unknown algorithm).
func isVotingCert(voter string, ct cppki.CertType, a algo.Algorithm) func(
	*x509.Certificate, cppki.CertType) bool {

	return func(cert *x509.Certificate, certType cppki.CertType) bool {
		return cert.Subject.CommonName == voter && certType == ct && hasAlgorithm(cert, a)
	}
}

func isRootCert(a algo.Algorithm) func(*x509.Certificate, cppki.CertType) bool {
	return func(cert *x509.Certificate, certType cppki.CertType) bool {
		return certType == cppki.Root && hasAlgorithm(cert, a)
	}
}

func hasAlgorithm(cert *x509.Certificate, a algo.Algorithm) bool {
	if cert.PublicKey == nil {
		return a == algo.Unknown
	}
	got, err := algo.FromCertificate(cert)
	return err == nil && got == a
}

func removeCert(trc *cppki.TRC, idx int) {
	trc.Certificates = slices.Delete(trc.Certificates, idx, idx+1)
}

// addVoter adds the voting certificates of one type for a voter, one per
// algorithm, from the testdata template (sensitive-voting.crt or
// regular-voting.crt) with the voter as common name.
func addVoter(t *testing.T, trc *cppki.TRC, file, voter string, algs ...algo.Algorithm) {
	t.Helper()
	for _, a := range algs {
		cert, _ := newTestCert(t, file, voter, a)
		trc.Certificates = append(trc.Certificates, cert)
	}
}

// TestTRCValidateV2 checks the payload rules of v2 TRCs: the signature
// algorithms, the key algorithms of the certificates, the voting certificates
// of every voter, the quorum, and the uniqueness of subjects per algorithm.
func TestTRCValidateV2(t *testing.T) {
	ecdsaMLDSA := []algo.Algorithm{algo.ECDSAP256, algo.MLDSA44}
	testCases := map[string]struct {
		trc func(t *testing.T) *cppki.TRC
		err error
	}{
		"valid": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a", "voter-b")
				return trc
			},
		},
		"valid with one algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, []algo.Algorithm{algo.MLDSA44}, "voter-a")
				return trc
			},
		},
		"valid with unknown algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				algs := []algo.Algorithm{algo.ECDSAP256, algo.Unknown}
				trc, _ := newV2BaseTRC(t, algs, "voter-a")
				return trc
			},
		},
		"valid with quorum equal to voters": {
			trc: func(t *testing.T) *cppki.TRC {
				// Both voters have the ISD-AS of the template: an AS may
				// have several voters.
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a", "voter-b")
				trc.Quorum = 2
				return trc
			},
		},
		"valid without root of one algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				removeCert(trc, certIndex(t, trc, isRootCert(algo.MLDSA44)))
				return trc
			},
		},
		"quorum larger than voters": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a", "voter-b")
				trc.Quorum = 3
				return trc
			},
			err: cppki.ErrNotEnoughVoters,
		},
		"no signature algorithms": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms = nil
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"too many signature algorithms": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				for i := range 15 {
					raw, err := asn1.Marshal(pkix.AlgorithmIdentifier{
						Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55324, 1, i},
					})
					require.NoError(t, err)
					trc.SignatureAlgorithms = append(trc.SignatureAlgorithms,
						cppki.TRCSignatureAlgorithm{
							Name:            "UNKNOWN-" + string(rune('A'+i)),
							RawKeyAlgorithm: raw,
						})
				}
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"duplicate signature algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms = append(trc.SignatureAlgorithms,
					trc.SignatureAlgorithms[0])
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"valid with shared signature algorithm name": {
			trc: func(t *testing.T) *cppki.TRC {
				algs := []algo.Algorithm{algo.ECDSAP256, algo.Unknown}
				trc, _ := newV2BaseTRC(t, algs, "voter-a")
				trc.SignatureAlgorithms[1].Name = "ECDSA-P256"
				return trc
			},
		},
		"name not canonical": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms[1].Name = "ml-dsa-44"
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"empty name": {
			trc: func(t *testing.T) *cppki.TRC {
				algs := []algo.Algorithm{algo.ECDSAP256, algo.Unknown}
				trc, _ := newV2BaseTRC(t, algs, "voter-a")
				trc.SignatureAlgorithms[1].Name = ""
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"algorithm does not match identifier": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms[1].Algorithm = algo.ECDSAP384
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"malformed algorithm identifier": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms = append(trc.SignatureAlgorithms,
					cppki.TRCSignatureAlgorithm{Name: "BROKEN", RawKeyAlgorithm: []byte{0x30}})
				return trc
			},
			err: cppki.ErrInvalidSignatureAlgorithms,
		},
		"no known signature algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, []algo.Algorithm{algo.Unknown}, "voter-a")
				return trc
			},
			err: cppki.ErrNoKnownSignatureAlgorithm,
		},
		"certificate algorithm not listed": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				trc.SignatureAlgorithms = trc.SignatureAlgorithms[:1]
				return trc
			},
			err: cppki.ErrKeyAlgorithmNotListed,
		},
		"voter without regular certificate of one algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a", "voter-b")
				removeCert(trc, certIndex(t, trc,
					isVotingCert("voter-b", cppki.Regular, algo.MLDSA44)))
				return trc
			},
			err: cppki.ErrIncompleteVoter,
		},
		"voter without sensitive certificate of one algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				removeCert(trc, certIndex(t, trc,
					isVotingCert("voter-a", cppki.Sensitive, algo.ECDSAP256)))
				return trc
			},
			err: cppki.ErrIncompleteVoter,
		},
		"voter without certificates of unknown algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				algs := []algo.Algorithm{algo.ECDSAP256, algo.Unknown}
				trc, _ := newV2BaseTRC(t, algs, "voter-a")
				removeCert(trc, certIndex(t, trc,
					isVotingCert("voter-a", cppki.Regular, algo.Unknown)))
				removeCert(trc, certIndex(t, trc,
					isVotingCert("voter-a", cppki.Sensitive, algo.Unknown)))
				return trc
			},
			err: cppki.ErrIncompleteVoter,
		},
		"valid with only regular certificates for a voter": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/regular-voting.crt", "voter-b", ecdsaMLDSA...)
				return trc
			},
		},
		"valid with only sensitive certificates for a voter": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/sensitive-voting.crt", "voter-b", ecdsaMLDSA...)
				return trc
			},
		},
		"valid with different subjects per voting type": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/sensitive-voting.crt", "voter-b sensitive",
					ecdsaMLDSA...)
				addVoter(t, trc, "./testdata/regular-voting.crt", "voter-b regular",
					ecdsaMLDSA...)
				trc.Quorum = 2
				return trc
			},
		},
		"sensitive voters fewer than quorum": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/regular-voting.crt", "voter-b", ecdsaMLDSA...)
				trc.Quorum = 2
				return trc
			},
			err: cppki.ErrNotEnoughVoters,
		},
		"regular voters fewer than quorum": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/sensitive-voting.crt", "voter-b", ecdsaMLDSA...)
				trc.Quorum = 2
				return trc
			},
			err: cppki.ErrNotEnoughVoters,
		},
		"voter with only regular certificate of one algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				addVoter(t, trc, "./testdata/regular-voting.crt", "voter-b", algo.MLDSA44)
				return trc
			},
			err: cppki.ErrIncompleteVoter,
		},
		"duplicate subject for type and algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				dup, _ := newTestCert(t, "./testdata/sensitive-voting.crt", "voter-a",
					algo.MLDSA44)
				trc.Certificates = append(trc.Certificates, dup)
				return trc
			},
			err: cppki.ErrDuplicate,
		},
		"duplicate root subject for algorithm": {
			trc: func(t *testing.T) *cppki.TRC {
				trc, _ := newV2BaseTRC(t, ecdsaMLDSA, "voter-a")
				dup, _ := newTestCert(t, "./testdata/cp-root.crt", "", algo.ECDSAP256)
				trc.Certificates = append(trc.Certificates, dup)
				return trc
			},
			err: cppki.ErrDuplicate,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tc.trc(t).Validate()
			if tc.err == nil {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.err)
		})
	}
}

// TestDecodeEncodedTRCv2Base checks that a valid v2 base TRC, with voting
// certificates of several algorithms under one subject, survives encoding and
// decoding.
func TestDecodeEncodedTRCv2Base(t *testing.T) {
	algs := []algo.Algorithm{algo.ECDSAP256, algo.MLDSA44, algo.Unknown}
	trc, _ := newV2BaseTRC(t, algs, "voter-a", "voter-b")
	raw, err := trc.Encode()
	require.NoError(t, err)
	dec, err := cppki.DecodeTRC(raw)
	require.NoError(t, err)

	dec.Raw = nil
	assert.Equal(t, *trc, dec)

	roots, err := dec.RootCerts()
	require.NoError(t, err)
	assert.Len(t, roots, 3)
}
