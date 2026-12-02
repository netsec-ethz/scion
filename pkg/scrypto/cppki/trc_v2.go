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

package cppki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"maps"
	"slices"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/algo"
)

// Limits of the signature algorithms of a v2 TRC.
const (
	maxSignatureAlgorithms   = 16
	maxSignatureAlgorithmLen = 64
)

var (
	// ErrInvalidSignatureAlgorithms indicates that the signature algorithms of
	// a v2 TRC are invalid.
	ErrInvalidSignatureAlgorithms = serrors.New("invalid signature algorithms")
	// ErrNoKnownSignatureAlgorithm indicates that no signature algorithm of a
	// v2 TRC is in the registry.
	ErrNoKnownSignatureAlgorithm = serrors.New("no known signature algorithm")
	// ErrKeyAlgorithmNotListed indicates a certificate whose key algorithm is
	// not in the signature algorithms of the TRC.
	ErrKeyAlgorithmNotListed = serrors.New("key algorithm not in signature algorithms")
	// ErrIncompleteVoter indicates a voter that does not have a voting
	// certificate of its type for every signature algorithm.
	ErrIncompleteVoter = serrors.New("voter without all voting certificates")
)

// validateSignatureAlgorithms checks the signature algorithms of a v2 TRC:
// there is at least one, at most 16, without duplicate algorithm identifiers
// (names may repeat), every entry of the registry has its canonical name, and
// at least one entry is in the registry.
func (trc *TRC) validateSignatureAlgorithms() error {
	algs := trc.SignatureAlgorithms
	if len(algs) == 0 || len(algs) > maxSignatureAlgorithms {
		return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, nil, "count", len(algs))
	}
	known := false
	for i, alg := range algs {
		if len(alg.Name) == 0 || len(alg.Name) > maxSignatureAlgorithmLen {
			return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, nil,
				"index", i, "reason", "invalid name length", "length", len(alg.Name))
		}
		var ai pkix.AlgorithmIdentifier
		if rest, err := asn1.Unmarshal(alg.RawKeyAlgorithm, &ai); err != nil || len(rest) > 0 {
			return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, err,
				"index", i, "reason", "invalid algorithm identifier")
		}
		if a := keyAlgorithmFromDER(alg.RawKeyAlgorithm); a != alg.Algorithm {
			return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, nil,
				"index", i, "reason", "algorithm does not match algorithm identifier",
				"algorithm", alg.Algorithm, "identifier", a)
		}
		if alg.Algorithm != algo.Unknown {
			known = true
			if alg.Name != alg.Algorithm.String() {
				return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, nil,
					"index", i, "reason", "not the canonical name",
					"name", alg.Name, "expected", alg.Algorithm.String())
			}
		}
		for j, other := range algs[:i] {
			if bytes.Equal(other.RawKeyAlgorithm, alg.RawKeyAlgorithm) {
				return serrors.JoinNoStack(ErrInvalidSignatureAlgorithms, nil,
					"reason", "duplicate", "indices", []int{j, i})
			}
		}
	}
	if !known {
		return ErrNoKnownSignatureAlgorithm
	}
	return nil
}

// certAlgorithms maps the index of every certificate of a v2 TRC to the index
// of its key algorithm in the signature algorithms. The key algorithm is read
// from the raw SubjectPublicKeyInfo, so that this also works for keys that Go
// cannot parse.
func (trc *TRC) certAlgorithms() (map[int]int, error) {
	algs := make(map[int]int, len(trc.Certificates))
	for i, cert := range trc.Certificates {
		raw, err := rawKeyAlgorithm(cert)
		if err != nil {
			return nil, serrors.Wrap("reading key algorithm", err, "index", i)
		}
		idx := slices.IndexFunc(trc.SignatureAlgorithms, func(a TRCSignatureAlgorithm) bool {
			return bytes.Equal(a.RawKeyAlgorithm, raw)
		})
		if idx < 0 {
			return nil, serrors.JoinNoStack(ErrKeyAlgorithmNotListed, nil,
				"index", i, "subject", cert.Subject)
		}
		algs[i] = idx
	}
	return algs, nil
}

// rawKeyAlgorithm returns the DER encoding of the AlgorithmIdentifier of the
// subject public key of the certificate.
func rawKeyAlgorithm(cert *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, serrors.New("trailing data after SubjectPublicKeyInfo")
	}
	return spki.Algorithm.FullBytes, nil
}

// validateTRCCert validates a certificate of a TRC like ValidateCert, with one
// exception: if its key algorithm is not in the registry (for example, an
// algorithm added in a later release), its signature algorithm is not
// checked. Voting and root certificates are signed with their own key, so
// their signature algorithm is that same unknown algorithm, and ValidateCert
// would reject them. Such certificates are only checked structurally and
// never used to verify anything.
func validateTRCCert(cert *x509.Certificate, knownKey bool) (CertType, error) {
	if knownKey || cert == nil {
		return ValidateCert(cert)
	}
	withoutSigAlg := *cert
	withoutSigAlg.SignatureAlgorithm = ValidSCIONSignatureAlgs[0]
	return ValidateCert(&withoutSigAlg)
}

// countVoters checks that every voter of a v2 TRC has a voting certificate of
// its type for every signature algorithm, and returns the number of sensitive
// and of regular voters. A voter is a subject DN within one voting type: as in
// v1, the sensitive and the regular voters are independent of each other.
func (trc *TRC) countVoters(cl classified) (sensitive, regular int, err error) {
	if sensitive, err = trc.countVotersOfType(cl, cl.Sensitive, Sensitive); err != nil {
		return 0, 0, err
	}
	if regular, err = trc.countVotersOfType(cl, cl.Regular, Regular); err != nil {
		return 0, 0, err
	}
	return sensitive, regular, nil
}

// countVotersOfType groups the voting certificates of one type by subject DN,
// checks that every group has a certificate for every signature algorithm,
// and returns the number of groups.
func (trc *TRC) countVotersOfType(cl classified, m certMap, ct CertType) (int, error) {
	type voterAlg struct {
		voter int
		alg   int
	}
	var voters []pkix.Name
	have := map[voterAlg]struct{}{}
	for _, i := range slices.Sorted(maps.Keys(m)) {
		subject := m[i].Subject
		v := slices.IndexFunc(voters, func(n pkix.Name) bool {
			return equalName(n, subject)
		})
		if v < 0 {
			voters = append(voters, subject)
			v = len(voters) - 1
		}
		have[voterAlg{voter: v, alg: cl.Algorithms[i]}] = struct{}{}
	}
	for v, name := range voters {
		for alg, entry := range trc.SignatureAlgorithms {
			if _, ok := have[voterAlg{voter: v, alg: alg}]; !ok {
				return 0, serrors.JoinNoStack(ErrIncompleteVoter, nil,
					"voter", name.String(), "type", ct, "algorithm", entry.Name)
			}
		}
	}
	return len(voters), nil
}

// byAlgorithm splits the certificates by key algorithm. For a v1 TRC, it
// returns the certificates as one group.
func (c classified) byAlgorithm(m certMap) []certMap {
	if c.Algorithms == nil {
		return []certMap{m}
	}
	groups := map[int]certMap{}
	for i, cert := range m {
		alg := c.Algorithms[i]
		if groups[alg] == nil {
			groups[alg] = certMap{}
		}
		groups[alg][i] = cert
	}
	return slices.Collect(maps.Values(groups))
}
