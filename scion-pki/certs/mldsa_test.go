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

package certs

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cms/protocol"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/private/app/command"
	"github.com/scionproto/scion/scion-pki/key"
)

// TestMLDSA creates an ML-DSA-44 control-plane PKI with 'create', checks it
// with 'validate' and 'inspect', and verifies the AS certificate chain against
// a v1 TRC with ML-DSA-44 voting and root certificates with 'verify'.
func TestMLDSA(t *testing.T) {
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	run := func(t *testing.T, cmd *cobra.Command, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		require.NoError(t, cmd.Execute(), "args: %v", args)
		return out.String()
	}
	create := func(t *testing.T, args ...string) {
		t.Helper()
		run(t, newCreateCmd(command.StringPather("test")), args...)
	}
	const subject = "testdata/create/subject.json"

	// Self-signed certificates with fresh ML-DSA-44 keys.
	for _, profile := range []string{"sensitive-voting", "regular-voting", "cp-root"} {
		create(t, "--profile", profile, "--curve", "ML-DSA-44",
			subject, file(profile+".crt"), file(profile+".key"))
	}
	// CA certificate with a fresh key.
	create(t, "--profile", "cp-ca", "--curve", "ml-dsa-44",
		"--ca", file("cp-root.crt"), "--ca-key", file("cp-root.key"),
		subject, file("cp-ca.crt"), file("cp-ca.key"))
	// AS certificate chain with an existing ML-DSA-44 key.
	asKey, err := key.GeneratePrivateKey("ml-dsa-44")
	require.NoError(t, err)
	encoded, err := key.EncodePEMPrivateKey(asKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file("cp-as.key"), encoded, 0o600))
	create(t, "--profile", "cp-as", "--key", file("cp-as.key"), "--bundle",
		"--ca", file("cp-ca.crt"), "--ca-key", file("cp-ca.key"),
		subject, file("cp-as.pem"))
	// CSR for an ML-DSA-44 key.
	create(t, "--csr", "--curve", "ml-dsa-44", subject, file("cp-as.csr"), file("csr.key"))

	certs := map[string]*x509.Certificate{}
	for _, name := range []string{
		"sensitive-voting.crt", "regular-voting.crt", "cp-root.crt", "cp-ca.crt",
	} {
		c, err := cppki.ReadPEMCerts(file(name))
		require.NoError(t, err)
		require.Len(t, c, 1)
		certs[name] = c[0]
	}
	chain, err := cppki.ReadPEMCerts(file("cp-as.pem"))
	require.NoError(t, err)
	require.Len(t, chain, 2)
	certs["cp-as.pem"] = chain[0]
	for name, c := range certs {
		assert.Equal(t, x509.MLDSA44, c.SignatureAlgorithm, name)
		assert.Equal(t, x509.MLDSA, c.PublicKeyAlgorithm, name)
	}
	assert.True(t, asKey.Public().(*mldsa.PublicKey).Equal(chain[0].PublicKey))
	assert.NoError(t, chain[0].CheckSignatureFrom(certs["cp-ca.crt"]))
	assert.NoError(t, certs["cp-ca.crt"].CheckSignatureFrom(certs["cp-root.crt"]))

	rawCSR, err := os.ReadFile(file("cp-as.csr"))
	require.NoError(t, err)
	block, _ := pem.Decode(rawCSR)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA44, csr.SignatureAlgorithm)
	assert.NoError(t, csr.CheckSignature())

	t.Run("validate", func(t *testing.T) {
		for _, args := range [][]string{
			{"--type", "sensitive-voting", file("sensitive-voting.crt")},
			{"--type", "regular-voting", file("regular-voting.crt")},
			{"--type", "cp-root", file("cp-root.crt")},
			{"--type", "cp-ca", file("cp-ca.crt")},
			{"--type", "chain", file("cp-as.pem")},
		} {
			run(t, newValidateCmd(command.StringPather("test")), args...)
		}
	})

	t.Run("inspect", func(t *testing.T) {
		out := run(t, newInspectCmd(command.StringPather("test")), file("cp-as.pem"))
		assert.Contains(t, out, "Public Key Algorithm: ML-DSA\n")
		assert.Contains(t, out, "Public-Key: (10496 bit)")
		assert.Contains(t, out, "Parameter Set: ML-DSA-44\n")
		assert.Contains(t, out, "Signature Algorithm: ML-DSA-44")

		out = run(t, newInspectCmd(command.StringPather("test")), "--short", file("cp-as.pem"))
		assert.Contains(t, out, "X.509v3 TLS Certificate (ML-DSA-44)")
		assert.Contains(t, out, "X.509v3 Intermediate CA Certificate (ML-DSA-44)")

		out = run(t, newInspectCmd(command.StringPather("test")), "--short", file("cp-as.csr"))
		assert.Contains(t, out, "X.509v3 Certificate Signing Request (ML-DSA-44)")
	})

	t.Run("verify", func(t *testing.T) {
		trcFile := file("ISD1-B1-S1.trc")
		writeMLDSATRC(t, trcFile, certs,
			map[string]string{
				"sensitive-voting.crt": file("sensitive-voting.key"),
				"regular-voting.crt":   file("regular-voting.key"),
			},
		)
		run(t, newVerifyCmd(command.StringPather("test")), "--trc", trcFile, file("cp-as.pem"))
		run(t, newVerifyCmd(command.StringPather("test")),
			"ca", "--trc", trcFile, file("cp-ca.crt"))
	})
}

// writeMLDSATRC writes a base TRC with the voting and root certificates in
// certs, signed by the voters.
func writeMLDSATRC(
	t *testing.T,
	filename string,
	certs map[string]*x509.Certificate,
	voters map[string]string,
) {
	t.Helper()
	root := certs["cp-root.crt"]
	notBefore := root.NotBefore
	for name := range voters {
		if nb := certs[name].NotBefore; nb.After(notBefore) {
			notBefore = nb
		}
	}
	trc := cppki.TRC{
		Version:           1,
		ID:                cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
		Validity:          cppki.Validity{NotBefore: notBefore, NotAfter: root.NotAfter},
		GracePeriod:       0,
		Quorum:            1,
		CoreASes:          []addr.AS{addr.MustParseAS("ff00:0:111")},
		AuthoritativeASes: []addr.AS{addr.MustParseAS("ff00:0:111")},
		Description:       "ML-DSA-44 test TRC",
		Certificates: []*x509.Certificate{
			certs["sensitive-voting.crt"],
			certs["regular-voting.crt"],
			root,
		},
	}
	require.NoError(t, trc.Validate())
	raw, err := trc.Encode()
	require.NoError(t, err)
	eci, err := protocol.NewDataEncapsulatedContentInfo(raw)
	require.NoError(t, err)
	sd, err := protocol.NewSignedData(eci)
	require.NoError(t, err)
	for name, keyFile := range voters {
		signer, err := key.LoadPrivateKey("", keyFile)
		require.NoError(t, err)
		require.NoError(t, sd.AddSignerInfo([]*x509.Certificate{certs[name]}, signer))
	}
	signed := cppki.SignedTRC{TRC: trc, SignerInfos: sd.SignerInfos}
	packed, err := signed.Encode()
	require.NoError(t, err)
	decoded, err := cppki.DecodeSignedTRC(packed)
	require.NoError(t, err)
	require.NoError(t, decoded.Verify(nil))
	require.NoError(t, os.WriteFile(filename, packed, 0o644))

	// The TRC is valid for at least a few seconds from now.
	require.True(t, trc.Validity.Contains(time.Now()))
}
