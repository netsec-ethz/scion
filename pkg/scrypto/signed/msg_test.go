// Copyright 2020 Anapaya Systems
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

package signed_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/signed"
)

func TestSign(t *testing.T) {
	testCases := map[string]struct {
		Signer         func(t *testing.T) crypto.Signer
		Header         signed.Header
		AssociatedData []byte
		ErrAssertion   assert.ErrorAssertionFunc
	}{
		"ECDSAWithSHA256": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"ECDSAWithSHA384": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA384,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"ECDSAWithSHA512": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA512,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"MLDSA44": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.MLDSA44,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"MLDSA44 with P-256 key": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.MLDSA44,
				Timestamp:          time.Now().UTC(),
			},
			ErrAssertion: assert.Error,
		},
		"ECDSAWithSHA256 with ML-DSA-44 key": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Timestamp:          time.Now().UTC(),
			},
			ErrAssertion: assert.Error,
		},
		"MLDSA44 with ML-DSA-65 key": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.MLDSA44,
				Timestamp:          time.Now().UTC(),
			},
			ErrAssertion: assert.Error,
		},
		"with associated data": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm:   signed.ECDSAWithSHA256,
				Metadata:             []byte("some metadata"),
				Timestamp:            time.Now().UTC(),
				VerificationKeyID:    []byte("some key id"),
				AssociatedDataLength: 12,
			},
			AssociatedData: []byte("not included"),
			ErrAssertion:   assert.NoError,
		},
		"no timestamp": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Metadata:           []byte("some metadata"),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"no key ID": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
			},
			ErrAssertion: assert.NoError,
		},
		"no metadata": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.NoError,
		},
		"nil signer": {
			Signer: func(t *testing.T) crypto.Signer {
				return nil
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Metadata:           []byte("some metadata"),
				VerificationKeyID:  []byte("some key id"),
				Timestamp:          time.Now().UTC(),
			},
			ErrAssertion: assert.Error,
		},
		"unknown algorithm": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: 1337,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.Error,
		},
		"algorithm mismatch": {
			Signer: func(t *testing.T) crypto.Signer {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm: signed.ECDSAWithSHA256,
				Metadata:           []byte("some metadata"),
				Timestamp:          time.Now().UTC(),
				VerificationKeyID:  []byte("some key id"),
			},
			ErrAssertion: assert.Error,
		},
		"associated data length does not match": {
			Signer: func(t *testing.T) crypto.Signer {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return priv
			},
			Header: signed.Header{
				SignatureAlgorithm:   signed.ECDSAWithSHA256,
				Metadata:             []byte("some metadata"),
				Timestamp:            time.Now().UTC(),
				VerificationKeyID:    []byte("some key id"),
				AssociatedDataLength: 10,
			},
			AssociatedData: []byte("not included"),
			ErrAssertion:   assert.Error,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body := []byte("super securely signed message")

			msg, err := signed.Sign(tc.Header, body, tc.Signer(t), tc.AssociatedData)
			tc.ErrAssertion(t, err)
			if err != nil {
				return
			}

			hdr, err := signed.ExtractUnverifiedHeader(msg)
			require.NoError(t, err)
			assert.Equal(t, signed.UnverifiedHeader(tc.Header), *hdr)
		})
	}
}

func TestVerify(t *testing.T) {
	now := time.Now().UTC()

	testCases := map[string]struct {
		Input          func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey)
		Message        *signed.Message
		AssociatedData []byte
		ErrAssertion   assert.ErrorAssertionFunc
	}{
		"ECDSAWithSHA256": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA256,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA256,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"ECDSAWithSHA384": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA384,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA384,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"ECDSAWithSHA512": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA512,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA512,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"MLDSA44": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm: signed.MLDSA44,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm: signed.MLDSA44,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"MLDSA44 with associated data": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm:   signed.MLDSA44,
					Timestamp:            now,
					AssociatedDataLength: 12,
				}
				data := []byte("not included")

				s, err := signed.Sign(hdr, []byte("some body"), priv, data)
				require.NoError(t, err)
				return s, data, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm:   signed.MLDSA44,
					Timestamp:            now,
					AssociatedDataLength: 12,
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"MLDSA44 wrong key": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				other, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				hdr := signed.Header{SignatureAlgorithm: signed.MLDSA44}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, other.Public()
			},
			ErrAssertion: assert.Error,
		},
		"MLDSA44 header with P-256 key": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				s := signUnchecked(t, signed.MLDSA44, priv)
				return s, nil, priv.Public()
			},
			ErrAssertion: assert.Error,
		},
		"ECDSAWithSHA256 header with ML-DSA-44 key": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				s := signUnchecked(t, signed.ECDSAWithSHA256, priv)
				return s, nil, priv.Public()
			},
			ErrAssertion: assert.Error,
		},
		"with associated data": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm:   signed.ECDSAWithSHA256,
					Metadata:             []byte("some metadata"),
					Timestamp:            now,
					VerificationKeyID:    []byte("some key id"),
					AssociatedDataLength: 12,
				}

				data := []byte("not included")

				s, err := signed.Sign(hdr, []byte("some body"), priv, data)
				require.NoError(t, err)
				return s, data, priv.Public()
			},
			Message: &signed.Message{
				Header: signed.Header{
					SignatureAlgorithm:   signed.ECDSAWithSHA256,
					Metadata:             []byte("some metadata"),
					Timestamp:            now,
					VerificationKeyID:    []byte("some key id"),
					AssociatedDataLength: 12,
				},
				Body: []byte("some body"),
			},
			ErrAssertion: assert.NoError,
		},
		"nil key": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm: signed.ECDSAWithSHA512,
					Metadata:           []byte("some metadata"),
					Timestamp:          now,
					VerificationKeyID:  []byte("some key id"),
				}

				s, err := signed.Sign(hdr, []byte("some body"), priv)
				require.NoError(t, err)
				return s, nil, nil
			},
			ErrAssertion: assert.Error,
		},
		"malformed headerAndBody": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return &cryptopb.SignedMessage{
					HeaderAndBody: []byte("someweirdmalformedthingy"),
				}, nil, priv
			},
			ErrAssertion: assert.Error,
		},
		"malformed header": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)

				hdrAndBody := &cryptopb.HeaderAndBody{
					Header: []byte("someweirdmalformedthingy"),
					Body:   []byte("body"),
				}
				rawHdrAndBody, err := proto.Marshal(hdrAndBody)
				require.NoError(t, err)
				return &cryptopb.SignedMessage{
					HeaderAndBody: rawHdrAndBody,
				}, nil, priv
			},
			ErrAssertion: assert.Error,
		},
		"associated data missing": {
			Input: func(t *testing.T) (*cryptopb.SignedMessage, []byte, crypto.PublicKey) {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				hdr := signed.Header{
					SignatureAlgorithm:   signed.ECDSAWithSHA256,
					Metadata:             []byte("some metadata"),
					Timestamp:            now,
					VerificationKeyID:    []byte("some key id"),
					AssociatedDataLength: 12,
				}

				data := []byte("not included")
				s, err := signed.Sign(hdr, []byte("some body"), priv, data)
				require.NoError(t, err)
				return s, nil, priv.Public()
			},
			ErrAssertion: assert.Error,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signedMsg, associatedData, key := tc.Input(t)
			msg, err := signed.Verify(signedMsg, key, associatedData)
			tc.ErrAssertion(t, err)
			assert.Equal(t, tc.Message, msg)
		})
	}
}

func TestComputeSignatureInput(t *testing.T) {
	testCases := map[string]struct {
		Algo           signed.SignatureAlgorithm
		HeaderAndBody  []byte
		AssociatedData [][]byte
		Expected       []byte
	}{
		"PureEd25519": {
			Algo:          signed.PureEd25519,
			HeaderAndBody: []byte("headerAndBody"),
			AssociatedData: [][]byte{
				[]byte("Associated"),
				[]byte("Data"),
			},
			Expected: []byte("headerAndBodyAssociatedData"),
		},
		"MLDSA44": {
			Algo:          signed.MLDSA44,
			HeaderAndBody: []byte("headerAndBody"),
			AssociatedData: [][]byte{
				[]byte("Associated"),
				[]byte("Data"),
			},
			Expected: []byte("headerAndBodyAssociatedData"),
		},
		"ECDSAWithSHA256": {
			Algo:          signed.ECDSAWithSHA256,
			HeaderAndBody: []byte("headerAndBody"),
			AssociatedData: [][]byte{
				[]byte("Associated"),
				[]byte("Data"),
			},
			Expected: func() []byte {
				sum := sha256.Sum256([]byte("headerAndBodyAssociatedData"))
				return sum[:]
			}(),
		},
		"ECDSAWithSHA384": {
			Algo:          signed.ECDSAWithSHA384,
			HeaderAndBody: []byte("headerAndBody"),
			AssociatedData: [][]byte{
				[]byte("Associated"),
				[]byte("Data"),
			},
			Expected: func() []byte {
				sum := sha512.Sum384([]byte("headerAndBodyAssociatedData"))
				return sum[:]
			}(),
		},
		"ECDSAWithSHA512": {
			Algo:          signed.ECDSAWithSHA512,
			HeaderAndBody: []byte("headerAndBody"),
			AssociatedData: [][]byte{
				[]byte("Associated"),
				[]byte("Data"),
			},
			Expected: func() []byte {
				sum := sha512.Sum512([]byte("headerAndBodyAssociatedData"))
				return sum[:]
			}(),
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in, _ := signed.ComputeSignatureInput(tc.Algo, tc.HeaderAndBody, tc.AssociatedData...)
			assert.Equal(t, tc.Expected, in)
		})
	}
}

// signUnchecked creates a signed message with the given header algorithm,
// without the check of signed.Sign that the algorithm matches the key. The
// signature itself is valid for the key.
func signUnchecked(t *testing.T, algo signed.SignatureAlgorithm,
	signer crypto.Signer,
) *cryptopb.SignedMessage {
	pbAlgo := map[signed.SignatureAlgorithm]cryptopb.SignatureAlgorithm{
		signed.ECDSAWithSHA256: cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		signed.ECDSAWithSHA384: cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384,
		signed.ECDSAWithSHA512: cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA512,
		signed.MLDSA44:         cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ML_DSA_44,
	}[algo]
	rawHdr, err := proto.Marshal(&cryptopb.Header{SignatureAlgorithm: pbAlgo})
	require.NoError(t, err)
	rawHdrAndBody, err := proto.Marshal(&cryptopb.HeaderAndBody{
		Header: rawHdr,
		Body:   []byte("some body"),
	})
	require.NoError(t, err)
	// Sign the signature input as is, so that it also works for an input that
	// is (or is not) pre-hashed for the other key type.
	input, _ := signed.ComputeSignatureInput(algo, rawHdrAndBody)
	var sig []byte
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, k, input)
	case *mldsa.PrivateKey:
		sig, err = k.Sign(nil, input, nil)
	default:
		require.FailNowf(t, "unsupported signer", "%T", signer)
	}
	require.NoError(t, err)
	return &cryptopb.SignedMessage{
		HeaderAndBody: rawHdrAndBody,
		Signature:     sig,
	}
}
