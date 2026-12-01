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

package cppki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/algo"
)

// numBaseFields is the number of fields of the payload before the optional
// context-tagged fields. It is the same in v1 and v2.
const numBaseFields = 11

// The context tags of the optional fields at the end of the payload. The
// fields [0] (localizedDescriptions) and [1] (descriptionLanguage) are
// skipped by the decoder and never encoded.
const (
	tagLocalizedDescriptions = 0
	tagDescriptionLanguage   = 1
	tagSignatureAlgorithms   = 2
)

// asn1ID is used to encode and decode the TRC ID.
type asn1ID struct {
	ISD    int64 `asn1:"iSD"`
	Serial int64 `asn1:"serialNumber"`
	Base   int64 `asn1:"baseNumber"`
}

type asn1Validity struct {
	NotBefore time.Time `asn1:"notBefore,generalized"`
	NotAfter  time.Time `asn1:"notAfter,generalized"`
}

// asn1TRCPayload is used to encode and decode the TRC payload.
type asn1TRCPayload struct {
	Version           int64           `asn1:"version"`
	ID                asn1ID          `asn1:"iD"`
	Validity          asn1Validity    `asn1:"validity"`
	GracePeriod       int64           `asn1:"gracePeriod"`
	NoTrustReset      bool            `asn1:"noTrustReset"`
	Votes             asn1.RawValue   `asn1:"votes"`
	Quorum            int64           `asn1:"votingQuorum"`
	CoreASes          []string        `asn1:"coreASes"`
	AuthoritativeASes []string        `asn1:"authoritativeASes"`
	Description       string          `asn1:"description,utf8"`
	Certificates      []asn1.RawValue `asn1:"certificates"`
}

// asn1SignatureAlgorithm is used to encode and decode an entry of the
// signatureAlgorithms field of a v2 TRC.
type asn1SignatureAlgorithm struct {
	Name      string        `asn1:"printable"`
	Algorithm asn1.RawValue `asn1:"algorithm"`
}

// DecodeTRC parses the payload form ASN.1 DER format. The payload keeps a
// reference to the input data.
func DecodeTRC(raw []byte) (TRC, error) {
	var a asn1TRCPayload
	rest, err := asn1.Unmarshal(raw, &a)
	if err != nil {
		return TRC{}, err
	}
	if len(rest) > 0 {
		return TRC{}, serrors.New("trailing data")
	}
	if a.Version != 0 && a.Version != 1 {
		return TRC{}, serrors.New("unsupported version", "version", a.Version)
	}
	votes, err := decodeVotes(a.Version, a.Votes)
	if err != nil {
		return TRC{}, serrors.Wrap("error parsing votes", err)
	}
	algs, err := decodeOptionalFields(a.Version, raw)
	if err != nil {
		return TRC{}, err
	}
	certs, err := decodeCertificates(a.Certificates)
	if err != nil {
		return TRC{}, serrors.Wrap("error parsing certificates", err)
	}
	cores, err := decodeASes(a.CoreASes)
	if err != nil {
		return TRC{}, serrors.Wrap("error parsing core ASes", err)
	}
	auths, err := decodeASes(a.AuthoritativeASes)
	if err != nil {
		return TRC{}, serrors.Wrap("error parsing authoritative ASes", err)
	}
	id, err := decodeID(a.ID)
	if err != nil {
		return TRC{}, serrors.Wrap("error decoding ID", err)
	}
	validity, err := decodeValidity(a.Validity)
	if err != nil {
		return TRC{}, serrors.Wrap("invalid validity", err)
	}
	pld := TRC{
		Raw:                 raw,
		Version:             int(a.Version) + 1,
		ID:                  id,
		Validity:            validity,
		GracePeriod:         time.Duration(a.GracePeriod) * time.Second,
		NoTrustReset:        a.NoTrustReset,
		Votes:               votes,
		Quorum:              int(a.Quorum),
		CoreASes:            cores,
		AuthoritativeASes:   auths,
		Description:         a.Description,
		Certificates:        certs,
		SignatureAlgorithms: algs,
	}
	if err := pld.Validate(); err != nil {
		return TRC{}, err
	}
	return pld, nil
}

// Encode encodes the payload in ASN.1 DER format.
func (trc *TRC) Encode() ([]byte, error) {
	if err := trc.Validate(); err != nil {
		return nil, err
	}
	certs, err := encodeCertificates(trc.Certificates)
	if err != nil {
		return nil, err
	}
	cores, err := encodeASes(trc.CoreASes)
	if err != nil {
		return nil, err
	}
	auths, err := encodeASes(trc.AuthoritativeASes)
	if err != nil {
		return nil, err
	}
	votes, err := encodeVotes(trc.Version, trc.Votes)
	if err != nil {
		return nil, err
	}
	a := asn1TRCPayload{
		Version: int64(trc.Version - 1),
		ID: asn1ID{
			ISD:    int64(trc.ID.ISD),
			Serial: int64(trc.ID.Serial),
			Base:   int64(trc.ID.Base),
		},
		Validity: asn1Validity{
			NotBefore: trc.Validity.NotBefore.UTC().Truncate(time.Second),
			NotAfter:  trc.Validity.NotAfter.UTC().Truncate(time.Second),
		},
		GracePeriod:       int64(trc.GracePeriod / time.Second),
		NoTrustReset:      trc.NoTrustReset,
		Votes:             votes,
		Quorum:            int64(trc.Quorum),
		CoreASes:          cores,
		AuthoritativeASes: auths,
		Description:       trc.Description,
		Certificates:      certs,
	}
	raw, err := asn1.Marshal(a)
	if err != nil || trc.Version == 1 {
		return raw, err
	}
	algs, err := encodeSignatureAlgorithms(trc.SignatureAlgorithms)
	if err != nil {
		return nil, err
	}
	return appendField(raw, algs)
}

// decodeOptionalFields checks the optional fields after the base fields of
// the payload and decodes the signature algorithms. In v1, [0] and [1] are
// ignored, and [2] is rejected. In v2, [0] and [1] are skipped, [2] is
// mandatory, and no field may follow it.
func decodeOptionalFields(version int64, raw []byte) ([]TRCSignatureAlgorithm, error) {
	fields, err := payloadFields(raw)
	if err != nil {
		return nil, err
	}
	optional := fields[numBaseFields:]
	if version == 0 {
		if slices.ContainsFunc(optional, func(f asn1.RawValue) bool {
			return isContextField(f, tagSignatureAlgorithms)
		}) {
			return nil, serrors.New("signatureAlgorithms in v1 TRC")
		}
		return nil, nil
	}
	for _, tag := range []int{tagLocalizedDescriptions, tagDescriptionLanguage} {
		if len(optional) > 0 && isContextField(optional[0], tag) {
			optional = optional[1:]
		}
	}
	if len(optional) == 0 || !isContextField(optional[0], tagSignatureAlgorithms) {
		return nil, serrors.New("signatureAlgorithms missing in v2 TRC")
	}
	if len(optional) > 1 {
		return nil, serrors.New("unknown field after signatureAlgorithms",
			"class", optional[1].Class, "tag", optional[1].Tag)
	}
	algs, err := decodeSignatureAlgorithms(optional[0])
	if err != nil {
		return nil, serrors.Wrap("error parsing signatureAlgorithms", err)
	}
	return algs, nil
}

// payloadFields returns the fields of the payload SEQUENCE.
func payloadFields(raw []byte) ([]asn1.RawValue, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return nil, err
	}
	var fields []asn1.RawValue
	for rest := seq.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	if len(fields) < numBaseFields {
		return nil, serrors.New("missing fields", "fields", len(fields))
	}
	return fields, nil
}

func isContextField(field asn1.RawValue, tag int) bool {
	return field.Class == asn1.ClassContextSpecific && field.Tag == tag
}

// appendField appends the encoded field to the encoded SEQUENCE.
func appendField(seq, field []byte) ([]byte, error) {
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &rv); err != nil {
		return nil, err
	}
	rv.Bytes = append(slices.Clone(rv.Bytes), field...)
	rv.FullBytes = nil
	return asn1.Marshal(rv)
}

func decodeSignatureAlgorithms(field asn1.RawValue) ([]TRCSignatureAlgorithm, error) {
	var entries []asn1SignatureAlgorithm
	if _, err := asn1.UnmarshalWithParams(field.FullBytes, &entries,
		"explicit,tag:2"); err != nil {
		return nil, err
	}
	algs := make([]TRCSignatureAlgorithm, 0, len(entries))
	for i, entry := range entries {
		var ai pkix.AlgorithmIdentifier
		rest, err := asn1.Unmarshal(entry.Algorithm.FullBytes, &ai)
		if err != nil {
			return nil, serrors.Wrap("invalid algorithm identifier", err, "index", i)
		}
		if len(rest) > 0 {
			return nil, serrors.New("trailing data in algorithm identifier", "index", i)
		}
		algs = append(algs, TRCSignatureAlgorithm{
			Name:            entry.Name,
			RawKeyAlgorithm: entry.Algorithm.FullBytes,
			Algorithm:       keyAlgorithmFromDER(entry.Algorithm.FullBytes),
		})
	}
	return algs, nil
}

func encodeSignatureAlgorithms(algs []TRCSignatureAlgorithm) ([]byte, error) {
	entries := make([]asn1SignatureAlgorithm, 0, len(algs))
	for _, alg := range algs {
		entries = append(entries, asn1SignatureAlgorithm{
			Name:      alg.Name,
			Algorithm: asn1.RawValue{FullBytes: alg.RawKeyAlgorithm},
		})
	}
	return asn1.MarshalWithParams(entries, "explicit,tag:2")
}

// keyAlgorithmFromDER returns the algorithm of the registry whose key
// AlgorithmIdentifier has exactly this DER encoding, or algo.Unknown.
func keyAlgorithmFromDER(raw []byte) algo.Algorithm {
	var ai pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(raw, &ai); err != nil || len(rest) > 0 {
		return algo.Unknown
	}
	a, err := algo.FromKeyAlgorithm(ai)
	if err != nil {
		return algo.Unknown
	}
	if der, err := asn1.Marshal(a.KeyAlgorithm()); err != nil || !bytes.Equal(der, raw) {
		return algo.Unknown
	}
	return a
}

func decodeID(raw asn1ID) (TRCID, error) {
	switch {
	case raw.ISD > int64(addr.MaxISD) || raw.ISD == 0:
		return TRCID{}, serrors.New("invalid ISD", "value", raw.ISD)
	case raw.Base == int64(scrypto.LatestVer):
		return TRCID{}, serrors.New("invalid base number")
	case raw.Serial == int64(scrypto.LatestVer):
		return TRCID{}, serrors.New("invalid serial number")
	case raw.Serial < raw.Base:
		return TRCID{}, serrors.New("base greater than serial",
			"base", raw.Base, "serial", raw.Serial)
	}
	id := TRCID{
		ISD:    addr.ISD(raw.ISD),
		Base:   scrypto.Version(raw.Base),
		Serial: scrypto.Version(raw.Serial),
	}
	return id, nil
}

func decodeValidity(a asn1Validity) (Validity, error) {
	validity := Validity(a)
	if err := validity.Validate(); err != nil {
		return Validity{}, err
	}
	return validity, nil
}

func decodeCertificates(rawCerts []asn1.RawValue) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for i, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, serrors.Wrap("error decoding certificate", err, "index", i)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func encodeCertificates(certs []*x509.Certificate) ([]asn1.RawValue, error) {
	encoded := make([]asn1.RawValue, 0, len(certs))
	for _, cert := range certs {
		var rv asn1.RawValue
		if _, err := asn1.Unmarshal(cert.Raw, &rv); err != nil {
			return nil, err
		}
		encoded = append(encoded, rv)
	}
	return encoded, nil
}

func decodeASes(rawASes []string) ([]addr.AS, error) {
	ases := make([]addr.AS, 0, len(rawASes))
	for _, rawAs := range rawASes {
		as, err := addr.ParseAS(rawAs)
		if err != nil {
			return nil, serrors.Wrap("error parsing AS", err, "input", rawAs)
		}
		if as == 0 {
			return nil, serrors.Wrap("wildcard AS", err)
		}
		ases = append(ases, as)
	}
	return ases, nil
}

func encodeASes(ases []addr.AS) ([]string, error) {
	encoded := make([]string, 0, len(ases))
	for _, as := range ases {
		if as == 0 || as > addr.MaxAS {
			return nil, serrors.New("invalid AS number")
		}
		encoded = append(encoded, as.String())
	}
	return encoded, nil
}

// decodeVotes decodes the votes: a flat list of indices in v1, where each
// index is a vote, and a list of votes with one index per algorithm in v2.
func decodeVotes(version int64, raw asn1.RawValue) ([][]int, error) {
	var nested [][]int64
	if version == 0 {
		var flat []int64
		if _, err := asn1.Unmarshal(raw.FullBytes, &flat); err != nil {
			return nil, err
		}
		for _, index := range flat {
			nested = append(nested, []int64{index})
		}
	} else if _, err := asn1.Unmarshal(raw.FullBytes, &nested); err != nil {
		return nil, err
	}
	votes := make([][]int, 0, len(nested))
	for _, vote := range nested {
		indices := make([]int, 0, len(vote))
		for _, index := range vote {
			indices = append(indices, int(index))
		}
		votes = append(votes, indices)
	}
	return votes, nil
}

// encodeVotes encodes the votes: as a flat list of indices in v1, and as a
// list of votes in v2.
func encodeVotes(version int, votes [][]int) (asn1.RawValue, error) {
	nested := make([][]int64, 0, len(votes))
	flat := make([]int64, 0, len(votes))
	for _, vote := range votes {
		indices := make([]int64, 0, len(vote))
		for _, index := range vote {
			indices = append(indices, int64(index))
		}
		nested = append(nested, indices)
		flat = append(flat, indices...)
	}
	var raw []byte
	var err error
	if version == 1 {
		raw, err = asn1.Marshal(flat)
	} else {
		raw, err = asn1.Marshal(nested)
	}
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: raw}, nil
}
