// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	stdx509 "crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/siderolabs/crypto/x509"
)

//nolint:goconst
func TestNewKeyViaPEM(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		algo string
	}{
		{
			name: "RSA",
			algo: "rsa",
		},
		{
			name: "Ed25519",
			algo: "ed25519",
		},
		{
			name: "ECDSA",
			algo: "ecdsa",
		},
		{
			name: "ML-DSA",
			algo: "mldsa",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var keyPEM *x509.PEMEncodedKey

			switch tt.algo {
			case "rsa":
				key, err := x509.NewRSAKey()
				require.NoError(t, err)

				keyPEM = &x509.PEMEncodedKey{
					Key: key.KeyPEM,
				}
			case "ed25519":
				key, err := x509.NewEd25519Key()
				require.NoError(t, err)

				keyPEM = &x509.PEMEncodedKey{
					Key: key.PrivateKeyPEM,
				}
			case "ecdsa":
				key, err := x509.NewECDSAKey()
				require.NoError(t, err)

				keyPEM = &x509.PEMEncodedKey{
					Key: key.KeyPEM,
				}
			case "mldsa":
				key, err := x509.NewMLDSAKey()
				require.NoError(t, err)

				keyPEM = &x509.PEMEncodedKey{
					Key: key.PrivateKeyPEM,
				}
			}

			switch tt.algo {
			case "rsa":
				_, err := keyPEM.GetRSAKey()
				require.NoError(t, err)
			case "ed25519":
				_, err := keyPEM.GetEd25519Key()
				require.NoError(t, err)
			case "ecdsa":
				_, err := keyPEM.GetECDSAKey()
				require.NoError(t, err)
			case "mldsa":
				_, err := keyPEM.GetMLDSAKey()
				require.NoError(t, err)
			}

			k, err := keyPEM.GetKey()
			require.NoError(t, err)

			switch tt.algo {
			case "rsa":
				assert.IsType(t, &x509.RSAKey{}, k)
			case "ed25519":
				assert.IsType(t, &x509.Ed25519Key{}, k)
			case "ecdsa":
				assert.IsType(t, &x509.ECDSAKey{}, k)
			case "mldsa":
				assert.IsType(t, &x509.MLDSAKey{}, k)
			}
		})
	}
}

func TestNewKeyFromFile(t *testing.T) {
	t.Parallel()

	key, err := x509.NewRSAKey()
	require.NoError(t, err)

	tmpDir := t.TempDir()

	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "key.pem"), key.KeyPEM, 0o600))

	loaded, err := x509.NewKeyFromFile(filepath.Join(tmpDir, "key.pem"))
	require.NoError(t, err)

	assert.Equal(t, key.KeyPEM, loaded.Key)

	_, err = loaded.GetRSAKey()
	require.NoError(t, err)
}

func TestPEMEncodedKeyRSA(t *testing.T) {
	t.Parallel()

	key, err := x509.NewRSAKey()
	require.NoError(t, err)

	encoded := &x509.PEMEncodedKey{
		Key: key.KeyPEM,
	}

	marshaled, err := yaml.Marshal(encoded)
	require.NoError(t, err)

	var decoded x509.PEMEncodedKey

	require.NoError(t, yaml.Unmarshal(marshaled, &decoded))

	decodedKey, err := decoded.GetRSAKey()
	require.NoError(t, err)

	assert.Equal(t, key.KeyPEM, decodedKey.KeyPEM)
	assert.Equal(t, key.PublicKeyPEM, decodedKey.PublicKeyPEM)
}

func TestPEMEncodedKeyEd25519(t *testing.T) {
	t.Parallel()

	key, err := x509.NewEd25519Key()
	require.NoError(t, err)

	encoded := &x509.PEMEncodedKey{
		Key: key.PrivateKeyPEM,
	}

	marshaled, err := yaml.Marshal(encoded)
	require.NoError(t, err)

	var decoded x509.PEMEncodedKey

	require.NoError(t, yaml.Unmarshal(marshaled, &decoded))

	decodedKey, err := decoded.GetEd25519Key()
	require.NoError(t, err)

	assert.Equal(t, key.PrivateKey, decodedKey.PrivateKey)
	assert.Equal(t, key.PublicKey, decodedKey.PublicKey)
	assert.Equal(t, key.PrivateKeyPEM, decodedKey.PrivateKeyPEM)
	assert.Equal(t, key.PublicKeyPEM, decodedKey.PublicKeyPEM)
}

func TestPEMEncodedKeyECDSA(t *testing.T) {
	t.Parallel()

	key, err := x509.NewECDSAKey()
	require.NoError(t, err)

	encoded := &x509.PEMEncodedKey{
		Key: key.KeyPEM,
	}

	marshaled, err := yaml.Marshal(encoded)
	require.NoError(t, err)

	var decoded x509.PEMEncodedKey

	require.NoError(t, yaml.Unmarshal(marshaled, &decoded))

	decodedKey, err := decoded.GetECDSAKey()
	require.NoError(t, err)

	assert.Equal(t, key.KeyPEM, decodedKey.KeyPEM)
	assert.Equal(t, key.PublicKeyPEM, decodedKey.PublicKeyPEM)
}

func TestPEMEncodedKeyMLDSA(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string

		opts []x509.Option

		expectedParams mldsa.Parameters
	}{
		{
			name:           "default",
			expectedParams: mldsa.MLDSA44(),
		},
		{
			name:           "ML-DSA-44",
			opts:           []x509.Option{x509.MLDSA(true)},
			expectedParams: mldsa.MLDSA44(),
		},
		{
			name:           "ML-DSA-65",
			opts:           []x509.Option{x509.SignatureAlgorithm(stdx509.MLDSA65)},
			expectedParams: mldsa.MLDSA65(),
		},
		{
			name:           "ML-DSA-87",
			opts:           []x509.Option{x509.SignatureAlgorithm(stdx509.MLDSA87)},
			expectedParams: mldsa.MLDSA87(),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			key, err := x509.NewMLDSAKey(test.opts...)
			require.NoError(t, err)

			assert.Equal(t, test.expectedParams, key.PublicKey.Parameters())

			encoded := &x509.PEMEncodedKey{
				Key: key.PrivateKeyPEM,
			}

			marshaled, err := yaml.Marshal(encoded)
			require.NoError(t, err)

			var decoded x509.PEMEncodedKey

			require.NoError(t, yaml.Unmarshal(marshaled, &decoded))

			decodedKey, err := decoded.GetMLDSAKey()
			require.NoError(t, err)

			assert.True(t, key.PrivateKey.Equal(decodedKey.PrivateKey))
			assert.True(t, key.PublicKey.Equal(decodedKey.PublicKey))
			assert.Equal(t, key.PrivateKeyPEM, decodedKey.PrivateKeyPEM)
			assert.Equal(t, key.PublicKeyPEM, decodedKey.PublicKeyPEM)

			// public key PEM is a standard PKIX public key
			block, _ := pem.Decode(key.PublicKeyPEM)
			require.NotNil(t, block)
			assert.Equal(t, x509.PEMTypePublic, block.Type)

			pub, err := stdx509.ParsePKIXPublicKey(block.Bytes)
			require.NoError(t, err)
			assert.True(t, key.PublicKey.Equal(pub))

			// wrong key type
			ed25519Key, err := x509.NewEd25519Key()
			require.NoError(t, err)

			_, err = (&x509.PEMEncodedKey{Key: ed25519Key.PrivateKeyPEM}).GetMLDSAKey()
			require.Error(t, err)
		})
	}
}

func TestKeyPEMOpenSSLInterop(t *testing.T) {
	t.Parallel()

	_, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found, skipping test")
	}

	t.Run("RSA", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()

		require.NoError(t, exec.CommandContext(t.Context(), "openssl", "genrsa", "-out", filepath.Join(tmpDir, "key.pem"), "2048").Run())

		key, err := x509.NewKeyFromFile(filepath.Join(tmpDir, "key.pem"))
		require.NoError(t, err)

		k, err := key.GetKey()
		require.NoError(t, err)

		require.IsType(t, &x509.RSAKey{}, k)
	})

	t.Run("Ed25519", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()

		require.NoError(t, exec.CommandContext(t.Context(), "openssl", "genpkey", "-algorithm", "ED25519", "-out", filepath.Join(tmpDir, "key.pem")).Run())

		key, err := x509.NewKeyFromFile(filepath.Join(tmpDir, "key.pem"))
		require.NoError(t, err)

		k, err := key.GetKey()
		require.NoError(t, err)

		require.IsType(t, &x509.Ed25519Key{}, k)
	})

	t.Run("ECDSA", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()

		require.NoError(t, exec.CommandContext(t.Context(), "openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", filepath.Join(tmpDir, "key.pem")).Run())

		key, err := x509.NewKeyFromFile(filepath.Join(tmpDir, "key.pem"))
		require.NoError(t, err)

		k, err := key.GetKey()
		require.NoError(t, err)

		require.IsType(t, &x509.ECDSAKey{}, k)
	})

	t.Run("ML-DSA", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()

		// Go only supports the seed-only private key format (RFC 9881)
		if err := exec.CommandContext(t.Context(), "openssl", "genpkey", "-algorithm", "ML-DSA-65",
			"-provparam", "ml-dsa.output_formats=seed-only",
			"-out", filepath.Join(tmpDir, "key.pem"),
		).Run(); err != nil {
			t.Skipf("openssl doesn't support ML-DSA: %v", err)
		}

		key, err := x509.NewKeyFromFile(filepath.Join(tmpDir, "key.pem"))
		require.NoError(t, err)

		k, err := key.GetKey()
		require.NoError(t, err)

		require.IsType(t, &x509.MLDSAKey{}, k)
		assert.Equal(t, mldsa.MLDSA65(), k.(*x509.MLDSAKey).PublicKey.Parameters()) //nolint:forcetypeassert,errcheck

		// openssl should agree on the public key
		out, err := exec.CommandContext(t.Context(), "openssl", "pkey", "-in", filepath.Join(tmpDir, "key.pem"), "-pubout").Output()
		require.NoError(t, err)

		assert.Equal(t, string(k.GetPublicKeyPEM()), string(out))

		// and the other way around, openssl should read the key generated by us
		ourKey, err := x509.NewMLDSAKey(x509.SignatureAlgorithm(stdx509.MLDSA87))
		require.NoError(t, err)

		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "our.pem"), ourKey.PrivateKeyPEM, 0o600))

		out, err = exec.CommandContext(t.Context(), "openssl", "pkey", "-in", filepath.Join(tmpDir, "our.pem"), "-pubout").Output()
		require.NoError(t, err)

		assert.Equal(t, string(ourKey.PublicKeyPEM), string(out))
	})
}

func TestECDSACurve(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		opts []x509.Option

		expectedCurve   elliptic.Curve
		expectedSigAlgo stdx509.SignatureAlgorithm
	}{
		{
			name:            "ECDSA",
			opts:            []x509.Option{x509.ECDSA(true)},
			expectedCurve:   elliptic.P256(),
			expectedSigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:            "ECDSA SHA512",
			opts:            []x509.Option{x509.ECDSASHA512(true)},
			expectedCurve:   elliptic.P256(),
			expectedSigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:            "P-256",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P256())},
			expectedCurve:   elliptic.P256(),
			expectedSigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:            "P-384",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P384())},
			expectedCurve:   elliptic.P384(),
			expectedSigAlgo: stdx509.ECDSAWithSHA384,
		},
		{
			name:            "P-521",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P521())},
			expectedCurve:   elliptic.P521(),
			expectedSigAlgo: stdx509.ECDSAWithSHA512,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			assertCurve := func(t *testing.T, keyPEM []byte) {
				t.Helper()

				key, err := (&x509.PEMEncodedCertificateAndKey{Key: keyPEM}).GetKey()
				require.NoError(t, err)

				require.IsType(t, &ecdsa.PrivateKey{}, key)
				assert.Equal(t, test.expectedCurve, key.(*ecdsa.PrivateKey).Curve) //nolint:forcetypeassert,errcheck
			}

			// standalone key
			key, err := x509.NewECDSAKey(test.opts...)
			require.NoError(t, err)

			assertCurve(t, key.KeyPEM)

			// CA: its key uses the curve
			ca, err := x509.NewSelfSignedCertificateAuthority(test.opts...)
			require.NoError(t, err)

			assertCurve(t, ca.KeyPEM)

			// re-load CA from PEM to make sure parsed CA is handled the same way
			ca, err = x509.NewCertificateAuthorityFromCertificateAndKey(x509.NewCertificateAndKeyFromCertificateAuthority(ca))
			require.NoError(t, err)

			// certificates issued by the CA match the curve of the CA, and the signature hash matches the curve
			keyPair, err := x509.NewKeyPair(ca)
			require.NoError(t, err)

			assertCurve(t, keyPair.KeyPEM)

			leaf, err := (&x509.PEMEncodedCertificate{Crt: keyPair.CrtPEM}).GetCert()
			require.NoError(t, err)

			assert.Equal(t, test.expectedSigAlgo, leaf.SignatureAlgorithm)
			require.NoError(t, leaf.CheckSignatureFrom(ca.Crt))

			crtAndKey, err := x509.NewCertificateAndKey(ca.Crt, ca.Key)
			require.NoError(t, err)

			assertCurve(t, crtAndKey.Key)

			csr, identity, err := x509.NewCSRAndIdentityFromCA(ca.Crt)
			require.NoError(t, err)

			assertCurve(t, identity.Key)
			assert.Equal(t, test.expectedSigAlgo, csr.X509CertificateRequest.SignatureAlgorithm)

			// CSR & identity with the explicit curve option
			_, identity, err = x509.NewECDSACSRAndIdentity(test.opts...)
			require.NoError(t, err)

			assertCurve(t, identity.Key)
		})
	}
}

func TestECDSACurveCASignature(t *testing.T) {
	t.Parallel()

	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSACurve(elliptic.P384()))
	require.NoError(t, err)

	assert.Equal(t, stdx509.ECDSAWithSHA384, ca.Crt.SignatureAlgorithm)

	ca, err = x509.NewSelfSignedCertificateAuthority(x509.ECDSACurve(elliptic.P521()))
	require.NoError(t, err)

	assert.Equal(t, stdx509.ECDSAWithSHA512, ca.Crt.SignatureAlgorithm)
}

func TestECDSAUnsupportedCurve(t *testing.T) {
	t.Parallel()

	_, err := x509.NewECDSAKey(x509.ECDSACurve(elliptic.P224()))
	require.EqualError(t, err, `unsupported ECDSA curve: "P-224"`)

	_, err = x509.NewSelfSignedCertificateAuthority(x509.ECDSACurve(elliptic.P224()))
	require.Error(t, err)

	// the curve is rejected for the keys issued by the CA as well
	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSA(true))
	require.NoError(t, err)

	_, err = x509.NewKeyPair(ca, x509.ECDSACurve(elliptic.P224()))
	require.ErrorContains(t, err, `unsupported ECDSA curve: "P-224"`)

	_, _, err = x509.NewCSRAndIdentityFromCA(ca.Crt, x509.ECDSACurve(elliptic.P224()))
	require.EqualError(t, err, `unsupported ECDSA curve: "P-224"`)

	_, err = x509.NewCertificateAndKey(ca.Crt, ca.Key, x509.ECDSACurve(elliptic.P224()))
	require.EqualError(t, err, `unsupported ECDSA curve: "P-224"`)

	// curve parameters which only pretend to be a supported curve
	fake := *elliptic.P224().Params()
	fake.Name = "P-256"

	_, err = x509.NewECDSAKey(x509.ECDSACurve(&fake))
	require.EqualError(t, err, `unsupported ECDSA curve: "P-256"`)
}

func assertECDSACurve(t *testing.T, expected elliptic.Curve, keyPEM []byte) {
	t.Helper()

	key, err := (&x509.PEMEncodedCertificateAndKey{Key: keyPEM}).GetKey()
	require.NoError(t, err)

	require.IsType(t, &ecdsa.PrivateKey{}, key)
	assert.Equal(t, expected, key.(*ecdsa.PrivateKey).Curve) //nolint:forcetypeassert,errcheck
}

func TestECDSADefaultCurve(t *testing.T) {
	t.Parallel()

	// nil curve selects P-256: explicit nil, and options not built from the defaults
	for _, test := range []struct {
		name string
		opts []x509.Option
	}{
		{
			name: "nil curve",
			opts: []x509.Option{x509.ECDSACurve(nil)},
		},
		{
			name: "copy options",
			opts: []x509.Option{x509.WithCopyOptions(&x509.Options{SignatureAlgorithm: stdx509.ECDSAWithSHA256})},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			key, err := x509.NewECDSAKey(test.opts...)
			require.NoError(t, err)

			assertECDSACurve(t, elliptic.P256(), key.KeyPEM)

			ca, err := x509.NewSelfSignedCertificateAuthority(test.opts...)
			require.NoError(t, err)

			assertECDSACurve(t, elliptic.P256(), ca.KeyPEM)
			assert.Equal(t, stdx509.ECDSAWithSHA256, ca.Crt.SignatureAlgorithm)

			_, identity, err := x509.NewECDSACSRAndIdentity(test.opts...)
			require.NoError(t, err)

			assertECDSACurve(t, elliptic.P256(), identity.Key)
		})
	}
}

func TestECDSACurveParams(t *testing.T) {
	t.Parallel()

	// any representation of a supported curve is accepted, and resolved to the named curve
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			t.Parallel()

			key, err := x509.NewECDSAKey(x509.ECDSACurve(curve.Params()))
			require.NoError(t, err)

			assertECDSACurve(t, curve, key.KeyPEM)

			ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSACurve(curve.Params()))
			require.NoError(t, err)

			assertECDSACurve(t, curve, ca.KeyPEM)

			keyPair, err := x509.NewKeyPair(ca, x509.ECDSACurve(curve.Params()))
			require.NoError(t, err)

			assertECDSACurve(t, curve, keyPair.KeyPEM)
		})
	}
}

func TestECDSACurveOptionOrder(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		opts []x509.Option

		expectedCurve   elliptic.Curve
		expectedSigAlgo stdx509.SignatureAlgorithm
		expectedError   string
	}{
		{
			name:            "curve, then ECDSA",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P384()), x509.ECDSA(true)},
			expectedCurve:   elliptic.P256(),
			expectedSigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:            "ECDSA, then curve",
			opts:            []x509.Option{x509.ECDSA(true), x509.ECDSACurve(elliptic.P384())},
			expectedCurve:   elliptic.P384(),
			expectedSigAlgo: stdx509.ECDSAWithSHA384,
		},
		{
			name:            "curve, then ECDSA SHA512",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P384()), x509.ECDSASHA512(true)},
			expectedCurve:   elliptic.P256(),
			expectedSigAlgo: stdx509.ECDSAWithSHA512,
		},
		{
			name:            "curve, then stronger hash",
			opts:            []x509.Option{x509.ECDSACurve(elliptic.P384()), x509.SignatureAlgorithm(stdx509.ECDSAWithSHA512)},
			expectedCurve:   elliptic.P384(),
			expectedSigAlgo: stdx509.ECDSAWithSHA512,
		},
		{
			name:          "curve, then weaker hash",
			opts:          []x509.Option{x509.ECDSACurve(elliptic.P521()), x509.SignatureAlgorithm(stdx509.ECDSAWithSHA256)},
			expectedError: "signature algorithm ECDSA-SHA256 is too weak for ECDSA P-521 CA, expected at least ECDSA-SHA512",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ca, err := x509.NewSelfSignedCertificateAuthority(test.opts...)
			if test.expectedError != "" {
				require.EqualError(t, err, test.expectedError)

				return
			}

			require.NoError(t, err)

			assertECDSACurve(t, test.expectedCurve, ca.KeyPEM)
			assert.Equal(t, test.expectedSigAlgo, ca.Crt.SignatureAlgorithm)
		})
	}
}

func TestECDSACertificateAuthorityTemplate(t *testing.T) {
	t.Parallel()

	newTemplate := func(t *testing.T, algo stdx509.SignatureAlgorithm) *stdx509.Certificate {
		t.Helper()

		serialNumber, err := x509.NewSerialNumber()
		require.NoError(t, err)

		return &stdx509.Certificate{
			SerialNumber:          serialNumber,
			SignatureAlgorithm:    algo,
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageDigitalSignature,
		}
	}

	// unset signature algorithm: the hash matches the curve
	ca, err := x509.ECDSACertificateAuthority(newTemplate(t, stdx509.UnknownSignatureAlgorithm), x509.ECDSACurve(elliptic.P521()))
	require.NoError(t, err)

	assertECDSACurve(t, elliptic.P521(), ca.KeyPEM)
	assert.Equal(t, stdx509.ECDSAWithSHA512, ca.Crt.SignatureAlgorithm)

	// no options: P-256, any ECDSA hash is accepted
	ca, err = x509.ECDSACertificateAuthority(newTemplate(t, stdx509.ECDSAWithSHA512))
	require.NoError(t, err)

	assertECDSACurve(t, elliptic.P256(), ca.KeyPEM)
	assert.Equal(t, stdx509.ECDSAWithSHA512, ca.Crt.SignatureAlgorithm)

	// hash weaker than the curve
	_, err = x509.ECDSACertificateAuthority(newTemplate(t, stdx509.ECDSAWithSHA256), x509.ECDSACurve(elliptic.P521()))
	require.EqualError(t, err, "signature algorithm ECDSA-SHA256 is too weak for ECDSA P-521 CA, expected at least ECDSA-SHA512")

	// not an ECDSA signature algorithm
	_, err = x509.ECDSACertificateAuthority(newTemplate(t, stdx509.PureEd25519))
	require.EqualError(t, err, "unsupported signature algorithm for ECDSA CA: Ed25519")
}

func TestECDSACurveFromCA(t *testing.T) {
	t.Parallel()

	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSACurve(elliptic.P384()))
	require.NoError(t, err)

	const mismatch = "requested ECDSA curve P-521 doesn't match the curve P-384 used for the certificate authority"

	// the curve which doesn't match the CA is rejected
	_, err = x509.NewKeyPair(ca, x509.ECDSACurve(elliptic.P521()))
	require.ErrorContains(t, err, mismatch)

	_, _, err = x509.NewCSRAndIdentityFromCA(ca.Crt, x509.ECDSACurve(elliptic.P521()))
	require.EqualError(t, err, mismatch)

	_, err = x509.NewCertificateAndKey(ca.Crt, ca.Key, x509.ECDSACurve(elliptic.P521()))
	require.EqualError(t, err, mismatch)

	// matching curve, and the options which don't request a curve are accepted
	for _, opts := range [][]x509.Option{
		{x509.ECDSACurve(elliptic.P384())},
		{x509.ECDSA(true)},
		{x509.ECDSASHA512(true)},
		nil,
	} {
		keyPair, err := x509.NewKeyPair(ca, opts...)
		require.NoError(t, err)

		assertECDSACurve(t, elliptic.P384(), keyPair.KeyPEM)

		crtAndKey, err := x509.NewCertificateAndKey(ca.Crt, ca.Key, opts...)
		require.NoError(t, err)

		assertECDSACurve(t, elliptic.P384(), crtAndKey.Key)
	}

	// the curve option is ignored for the CA with other key types
	for _, caOpt := range []x509.Option{x509.RSA(true), x509.MLDSA(true), nil} {
		var caOpts []x509.Option

		if caOpt != nil {
			caOpts = append(caOpts, caOpt, x509.Bits(2048))
		}

		otherCA, err := x509.NewSelfSignedCertificateAuthority(caOpts...)
		require.NoError(t, err)

		_, err = x509.NewKeyPair(otherCA, x509.ECDSACurve(elliptic.P521()))
		require.NoError(t, err)
	}
}

func TestECDSAUnsupportedCurveCA(t *testing.T) {
	t.Parallel()

	// CA with the curve not supported for key generation (e.g. loaded from a file) issues P-256 certificates
	caKey, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	serialNumber, err := x509.NewSerialNumber()
	require.NoError(t, err)

	template := &stdx509.Certificate{
		SerialNumber:          serialNumber,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageDigitalSignature,
	}

	caDER, err := stdx509.CreateCertificate(rand.Reader, template, template, caKey.Public(), caKey)
	require.NoError(t, err)

	caCrt, err := stdx509.ParseCertificate(caDER)
	require.NoError(t, err)

	crtAndKey, err := x509.NewCertificateAndKey(caCrt, caKey)
	require.NoError(t, err)

	key, err := crtAndKey.GetKey()
	require.NoError(t, err)

	require.IsType(t, &ecdsa.PrivateKey{}, key)
	assert.Equal(t, elliptic.P256(), key.(*ecdsa.PrivateKey).Curve) //nolint:forcetypeassert,errcheck
}
