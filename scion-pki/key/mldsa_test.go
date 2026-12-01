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

package key_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/private/app/command"
	"github.com/scionproto/scion/scion-pki/key"
)

// TestMLDSAKey checks that an ML-DSA-44 key created with 'private' works with
// 'public', 'fingerprint' and 'match certificate'.
func TestMLDSAKey(t *testing.T) {
	dir := t.TempDir()
	privFile := filepath.Join(dir, "ml-dsa-44.key")
	run := func(t *testing.T, cmd *cobra.Command, args ...string) error {
		t.Helper()
		cmd.SetArgs(args)
		return cmd.Execute()
	}

	// Generate the private key.
	err := run(t, key.NewPrivateCmd(command.StringPather("test")),
		"--curve", "ml-dsa-44", privFile)
	require.NoError(t, err)
	signer, err := key.LoadPrivateKey("", privFile)
	require.NoError(t, err)
	priv, ok := signer.(*mldsa.PrivateKey)
	require.True(t, ok, "unexpected key type %T", signer)
	assert.Equal(t, mldsa.MLDSA44(), priv.PublicKey().Parameters())
	assert.True(t, key.IsX509Signer(priv))

	// The private key is PKCS #8 with the seed only (RFC 9881).
	raw, err := os.ReadFile(privFile)
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	var pkcs8 struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	_, err = asn1.Unmarshal(block.Bytes, &pkcs8)
	require.NoError(t, err)
	assert.Equal(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, pkcs8.Algo.Algorithm)
	assert.Empty(t, pkcs8.Algo.Parameters.FullBytes)
	// IMPLICIT [0] OCTET STRING with the 32 byte seed.
	assert.Equal(t, append([]byte{0x80, 32}, priv.Bytes()...), pkcs8.PrivateKey)

	// Public key.
	pubFile := filepath.Join(dir, "ml-dsa-44.pub")
	err = run(t, key.NewPublicCmd(command.StringPather("test")), "--out", pubFile, privFile)
	require.NoError(t, err)
	raw, err = os.ReadFile(pubFile)
	require.NoError(t, err)
	block, _ = pem.Decode(raw)
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	assert.True(t, priv.PublicKey().Equal(pub))

	// Certificate for the key.
	certFile := filepath.Join(dir, "ml-dsa-44.crt")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ML-DSA-44"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		0o644)
	require.NoError(t, err)

	// Fingerprints.
	skid, err := cppki.SubjectKeyID(priv.Public())
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	fullDigest := sha1.Sum(spki)
	for _, file := range []string{privFile, pubFile, certFile} {
		for _, full := range []bool{false, true} {
			cmd := key.NewFingerprintCmd(command.StringPather("test"))
			var out bytes.Buffer
			cmd.SetOut(&out)
			args := []string{"--format", "hex", file}
			if full {
				args = append(args, "--full-key-digest")
			}
			require.NoError(t, run(t, cmd, args...))
			expected := hex.EncodeToString(skid)
			if full {
				expected = hex.EncodeToString(fullDigest[:])
			}
			assert.Equal(t, expected, strings.TrimSpace(out.String()), file)
		}
	}

	// Match the key with the certificate.
	match := func() *cobra.Command {
		cmd := key.Cmd(command.StringPather("test"))
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		return cmd
	}
	assert.NoError(t, run(t, match(), "match", "certificate", privFile, certFile))
	assert.Error(t, run(t, match(), "match", "certificate", privFile, "testdata/cert.pem"))
}
