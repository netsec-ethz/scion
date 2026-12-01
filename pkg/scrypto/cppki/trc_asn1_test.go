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

package cppki_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/algo"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

// TestDecodeEncodedPayload checks that the decoding the encoded payload
// results in the same payload. This is only a basic sanity check.
func TestDecodeEncodedTRC(t *testing.T) {
	regularCrt := loadCert(t, "./testdata/regular-voting.crt")
	trc := cppki.TRC{
		Version: 1,
		ID: cppki.TRCID{
			ISD:    1,
			Base:   3,
			Serial: 4,
		},
		Validity: cppki.Validity{
			NotBefore: regularCrt.NotBefore.Add(time.Hour),
			NotAfter:  regularCrt.NotAfter.Add(-time.Hour),
		},
		GracePeriod:  10 * time.Hour,
		NoTrustReset: false,
		Votes:        [][]int{{1}, {2}, {4}},
		Quorum:       1,
		CoreASes: []addr.AS{
			addr.MustParseAS("ff00:0:110"),
			addr.MustParseAS("ff00:0:120"),
		},
		AuthoritativeASes: []addr.AS{addr.MustParseAS("ff00:0:110")},
		Description:       "This is a testing ISD",
		Certificates: []*x509.Certificate{
			loadCert(t, "./testdata/sensitive-voting.crt"),
			regularCrt,
		},
	}
	raw, err := trc.Encode()
	require.NoError(t, err)
	dec, err := cppki.DecodeTRC(raw)
	require.NoError(t, err)

	dec.Raw = nil
	assert.Equal(t, trc, dec)
}

// TestEncodeTRCv1Unchanged checks that encoding a decoded v1 TRC gives the
// same bytes.
func TestEncodeTRCv1Unchanged(t *testing.T) {
	files := []string{
		"./testdata/ISD1-B1-S1.trc",
		"./testdata/ISD1-B1-S2.trc",
		"./testdata/ISD1-B1-S3.trc",
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			signed := loadTRC(t, file)
			raw, err := signed.TRC.Encode()
			require.NoError(t, err)
			assert.Equal(t, signed.TRC.Raw, raw)
		})
	}
}

// TestDecodeEncodedTRCv2 checks that decoding an encoded v2 payload, with
// nested votes and an unknown signature algorithm, results in the same
// payload.
func TestDecodeEncodedTRCv2(t *testing.T) {
	trc := newV2TRC(t)
	raw, err := trc.Encode()
	require.NoError(t, err)
	dec, err := cppki.DecodeTRC(raw)
	require.NoError(t, err)

	dec.Raw = nil
	assert.Equal(t, *trc, dec)
}

// TestDecodeTRCOptionalFields checks which fields after the base fields the
// decoder accepts: in v1, [0] and [1] are ignored and [2] is rejected; in v2,
// [0] and [1] are skipped, [2] is mandatory, and nothing may follow it. It
// also checks that the votes must have the syntax of their version.
func TestDecodeTRCOptionalFields(t *testing.T) {
	v1 := newV2TRC(t)
	v1.Version = 1
	v1.Votes = [][]int{{1}, {2}}
	v1.SignatureAlgorithms = nil
	rawV1, err := v1.Encode()
	require.NoError(t, err)
	rawV2, err := newV2TRC(t).Encode()
	require.NoError(t, err)

	fieldsV1 := splitPayload(t, rawV1)
	fieldsV2 := splitPayload(t, rawV2)
	require.Len(t, fieldsV1, 11)
	require.Len(t, fieldsV2, 12)
	baseV1, baseV2, algs := fieldsV1, fieldsV2[:11], fieldsV2[11]

	localized := contextField(t, 0, []asn1.RawValue{})
	language := contextField(t, 1, "en")
	unknown := contextField(t, 3, 42)
	withVersion := func(fields []asn1.RawValue, version int) []asn1.RawValue {
		raw, err := asn1.Marshal(version)
		require.NoError(t, err)
		return append([]asn1.RawValue{{FullBytes: raw}}, fields[1:]...)
	}
	join := func(base []asn1.RawValue, optional ...asn1.RawValue) []asn1.RawValue {
		return append(append([]asn1.RawValue{}, base...), optional...)
	}

	testCases := map[string]struct {
		fields       []asn1.RawValue
		ErrAssertion assert.ErrorAssertionFunc
	}{
		"v1": {
			fields:       baseV1,
			ErrAssertion: assert.NoError,
		},
		"v1 with [0] and [1]": {
			fields:       join(baseV1, localized, language),
			ErrAssertion: assert.NoError,
		},
		"v1 with [2]": {
			fields:       join(baseV1, algs),
			ErrAssertion: assert.Error,
		},
		"v1 with [0] and [2]": {
			fields:       join(baseV1, localized, algs),
			ErrAssertion: assert.Error,
		},
		"v1 with nested votes": {
			fields:       withVersion(baseV2, 0),
			ErrAssertion: assert.Error,
		},
		"v2": {
			fields:       join(baseV2, algs),
			ErrAssertion: assert.NoError,
		},
		"v2 with [0] and [1]": {
			fields:       join(baseV2, localized, language, algs),
			ErrAssertion: assert.NoError,
		},
		"v2 with [1]": {
			fields:       join(baseV2, language, algs),
			ErrAssertion: assert.NoError,
		},
		"v2 without [2]": {
			fields:       baseV2,
			ErrAssertion: assert.Error,
		},
		"v2 with [0] and [1] only": {
			fields:       join(baseV2, localized, language),
			ErrAssertion: assert.Error,
		},
		"v2 with [1] before [0]": {
			fields:       join(baseV2, language, localized, algs),
			ErrAssertion: assert.Error,
		},
		"v2 with unknown field after [2]": {
			fields:       join(baseV2, algs, unknown),
			ErrAssertion: assert.Error,
		},
		"v2 with [0] after [2]": {
			fields:       join(baseV2, algs, localized),
			ErrAssertion: assert.Error,
		},
		"v2 with flat votes": {
			fields:       join(withVersion(baseV1, 1), algs),
			ErrAssertion: assert.Error,
		},
		"unsupported version": {
			fields:       join(withVersion(baseV2, 2), algs),
			ErrAssertion: assert.Error,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := cppki.DecodeTRC(joinPayload(t, tc.fields))
			tc.ErrAssertion(t, err)
		})
	}
}

// TestDecodeTRCv2UnknownAlgorithm checks that the decoder keeps the name of a
// signature algorithm that is not in the registry, and maps the known ones to
// their registry algorithm.
func TestDecodeTRCv2UnknownAlgorithm(t *testing.T) {
	trc := newV2TRC(t)
	raw, err := trc.Encode()
	require.NoError(t, err)
	dec, err := cppki.DecodeTRC(raw)
	require.NoError(t, err)

	require.Len(t, dec.SignatureAlgorithms, 3)
	assert.Equal(t, algo.ECDSAP256, dec.SignatureAlgorithms[0].Algorithm)
	assert.Equal(t, algo.MLDSA44, dec.SignatureAlgorithms[1].Algorithm)
	assert.Equal(t, algo.Unknown, dec.SignatureAlgorithms[2].Algorithm)
	assert.Equal(t, "FUTURE-ALGORITHM", dec.SignatureAlgorithms[2].Name)
}

// newV2TRC returns a v2 TRC update with an unknown algorithm. It uses one
// certificate per type, so that it is valid with the rules of v1.
func newV2TRC(t *testing.T) *cppki.TRC {
	t.Helper()
	regularCrt := loadCert(t, "./testdata/regular-voting.crt")
	ecdsa, err := cppki.NewTRCSignatureAlgorithm(algo.ECDSAP256)
	require.NoError(t, err)
	mldsa, err := cppki.NewTRCSignatureAlgorithm(algo.MLDSA44)
	require.NoError(t, err)
	unknownKey, err := asn1.Marshal(pkix.AlgorithmIdentifier{
		Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55324, 42},
	})
	require.NoError(t, err)
	return &cppki.TRC{
		Version: 2,
		ID: cppki.TRCID{
			ISD:    1,
			Base:   3,
			Serial: 4,
		},
		Validity: cppki.Validity{
			NotBefore: regularCrt.NotBefore.Add(time.Hour),
			NotAfter:  regularCrt.NotAfter.Add(-time.Hour),
		},
		GracePeriod:  10 * time.Hour,
		NoTrustReset: false,
		Votes:        [][]int{{1, 2, 3}, {4, 5, 6}},
		Quorum:       1,
		CoreASes: []addr.AS{
			addr.MustParseAS("ff00:0:110"),
			addr.MustParseAS("ff00:0:120"),
		},
		AuthoritativeASes: []addr.AS{addr.MustParseAS("ff00:0:110")},
		Description:       "This is a testing ISD",
		Certificates: []*x509.Certificate{
			loadCert(t, "./testdata/sensitive-voting.crt"),
			regularCrt,
		},
		SignatureAlgorithms: []cppki.TRCSignatureAlgorithm{
			ecdsa,
			mldsa,
			{Name: "FUTURE-ALGORITHM", RawKeyAlgorithm: unknownKey, Algorithm: algo.Unknown},
		},
	}
}

// splitPayload returns the fields of an encoded TRC payload.
func splitPayload(t *testing.T, raw []byte) []asn1.RawValue {
	t.Helper()
	var seq asn1.RawValue
	_, err := asn1.Unmarshal(raw, &seq)
	require.NoError(t, err)
	var fields []asn1.RawValue
	for rest := seq.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &field)
		require.NoError(t, err)
		fields = append(fields, field)
	}
	return fields
}

// joinPayload encodes the fields as a TRC payload.
func joinPayload(t *testing.T, fields []asn1.RawValue) []byte {
	t.Helper()
	var content []byte
	for _, field := range fields {
		content = append(content, field.FullBytes...)
	}
	raw, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      content,
	})
	require.NoError(t, err)
	return raw
}

// contextField returns the value as an explicitly tagged field.
func contextField(t *testing.T, tag int, value any) asn1.RawValue {
	t.Helper()
	inner, err := asn1.Marshal(value)
	require.NoError(t, err)
	raw, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      inner,
	})
	require.NoError(t, err)
	return asn1.RawValue{FullBytes: raw}
}

func loadCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(name)
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}
