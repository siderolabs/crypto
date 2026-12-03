// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509_test

import (
	"crypto/mldsa"
	stdx509 "crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
