// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509_test

import (
	"crypto/mldsa"
	stdx509 "crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/crypto/x509"
)

func TestNewKeyPair(t *testing.T) {
	t.Parallel()

	rsaCA, err := x509.NewSelfSignedCertificateAuthority(x509.RSA(true))
	if err != nil {
		t.Fatal(err)
	}

	ed25519ca, err := x509.NewSelfSignedCertificateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	ecdsaCA, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSA(true))
	if err != nil {
		t.Fatal(err)
	}

	mldsaCA, err := x509.NewSelfSignedCertificateAuthority(x509.MLDSA(true))
	if err != nil {
		t.Fatal(err)
	}

	type args struct {
		ca      *x509.CertificateAuthority
		setters []x509.Option
	}

	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "valid RSA",
			args: args{
				ca: rsaCA,
			},
			wantErr: false,
		},
		{
			name: "valid Ed25519",
			args: args{
				ca: ed25519ca,
			},
			wantErr: false,
		},
		{
			name: "valid ECDSA",
			args: args{
				ca: ecdsaCA,
			},
			wantErr: false,
		},
		{
			name: "valid ML-DSA",
			args: args{
				ca: mldsaCA,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := x509.NewKeyPair(tt.args.ca, tt.args.setters...)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewKeyPair() error = %v, wantErr %v", err, tt.wantErr)

				return
			}
		})
	}
}

func TestNewKeyPairViaPEM(t *testing.T) {
	t.Parallel()

	tests := []struct { //nolint:govet
		name            string
		opt             x509.Option
		expectedSigAlgo stdx509.SignatureAlgorithm
	}{
		{
			name:            "valid RSA",
			opt:             x509.RSA(true),
			expectedSigAlgo: stdx509.SHA512WithRSA,
		},
		{
			name:            "valid RSA-SHA256",
			opt:             func(opts *x509.Options) { opts.SignatureAlgorithm = stdx509.SHA256WithRSA },
			expectedSigAlgo: stdx509.SHA256WithRSA,
		},
		{
			name:            "valid Ed25519",
			opt:             x509.RSA(false),
			expectedSigAlgo: stdx509.PureEd25519,
		},
		{
			name:            "valid ECDSA",
			opt:             x509.ECDSA(true),
			expectedSigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:            "valid ECDSA with SHA512",
			opt:             x509.ECDSASHA512(true),
			expectedSigAlgo: stdx509.ECDSAWithSHA512,
		},
		{
			name:            "valid ML-DSA-44",
			opt:             x509.MLDSA(true),
			expectedSigAlgo: stdx509.MLDSA44,
		},
		{
			name:            "valid ML-DSA-65",
			opt:             x509.SignatureAlgorithm(stdx509.MLDSA65),
			expectedSigAlgo: stdx509.MLDSA65,
		},
		{
			name:            "valid ML-DSA-87",
			opt:             x509.SignatureAlgorithm(stdx509.MLDSA87),
			expectedSigAlgo: stdx509.MLDSA87,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := []x509.Option{
				tt.opt,
				x509.Organization("kubernetes"),
				x509.NotAfter(time.Now().Add(87600 * time.Hour)),
				x509.NotBefore(time.Now()),
			}

			ca, err := x509.NewSelfSignedCertificateAuthority(opts...)
			require.NoError(t, err)

			assert.Equal(t, tt.expectedSigAlgo, ca.Crt.SignatureAlgorithm)

			pemEncoded := &x509.PEMEncodedCertificateAndKey{
				Crt: ca.CrtPEM,
				Key: ca.KeyPEM,
			}

			ca, err = x509.NewCertificateAuthorityFromCertificateAndKey(pemEncoded)
			require.NoError(t, err)

			keyPair, err := x509.NewKeyPair(ca)
			require.NoError(t, err)

			crt, err := (&x509.PEMEncodedCertificate{Crt: keyPair.CrtPEM}).GetCert()
			require.NoError(t, err)

			require.NoError(t, crt.CheckSignatureFrom(ca.Crt))

			if ca.Crt.PublicKeyAlgorithm == stdx509.MLDSA {
				// ML-DSA certificate uses the same parameter set as the CA
				assert.Equal(t, tt.expectedSigAlgo, crt.SignatureAlgorithm)
			}
		})
	}
}

// TestNewKeyPairIntermediateCA verifies that the key type follows the key of the CA,
// not the signature algorithm of the CA certificate (which is the key type of the issuer of the CA).
func TestNewKeyPairIntermediateCA(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		rootOpt         x509.Option
		newIntermediate func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error)

		expectedPublicKeyAlgorithm stdx509.PublicKeyAlgorithm
		expectedSigAlgo            stdx509.SignatureAlgorithm
	}{
		{
			name:    "ML-DSA-44 intermediate, ML-DSA-87 root",
			rootOpt: x509.SignatureAlgorithm(stdx509.MLDSA87),
			newIntermediate: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity(x509.MLDSA(true))
			},
			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSigAlgo:            stdx509.MLDSA44,
		},
		{
			name:    "ML-DSA-65 intermediate, Ed25519 root",
			rootOpt: x509.SignatureAlgorithm(stdx509.PureEd25519),
			newIntermediate: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity(x509.SignatureAlgorithm(stdx509.MLDSA65))
			},
			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSigAlgo:            stdx509.MLDSA65,
		},
		{
			name:    "Ed25519 intermediate, ML-DSA-87 root",
			rootOpt: x509.SignatureAlgorithm(stdx509.MLDSA87),
			newIntermediate: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewEd25519CSRAndIdentity()
			},
			expectedPublicKeyAlgorithm: stdx509.Ed25519,
			expectedSigAlgo:            stdx509.PureEd25519,
		},
		{
			name:    "ECDSA intermediate, RSA root",
			rootOpt: x509.RSA(true),
			newIntermediate: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewECDSACSRAndIdentity()
			},
			expectedPublicKeyAlgorithm: stdx509.ECDSA,
			expectedSigAlgo:            stdx509.ECDSAWithSHA256,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			root, err := x509.NewSelfSignedCertificateAuthority(test.rootOpt)
			require.NoError(t, err)

			csr, identity, err := test.newIntermediate()
			require.NoError(t, err)

			intermediateCrt, err := x509.NewCertificateFromCSRBytes(root.CrtPEM, root.KeyPEM, csr.X509CertificateRequestPEM)
			require.NoError(t, err)

			identity.Crt = intermediateCrt.X509CertificatePEM

			intermediate, err := x509.NewCertificateAuthorityFromCertificateAndKey(identity)
			require.NoError(t, err)

			keyPair, err := x509.NewKeyPair(intermediate)
			require.NoError(t, err)

			crt, err := (&x509.PEMEncodedCertificate{Crt: keyPair.CrtPEM}).GetCert()
			require.NoError(t, err)

			// the intermediate is not marked as a CA (the library can't issue CA certificates from a CSR),
			// so verify the signature directly
			require.NoError(t, intermediate.Crt.CheckSignature(crt.SignatureAlgorithm, crt.RawTBSCertificate, crt.Signature))

			assert.Equal(t, test.expectedPublicKeyAlgorithm, crt.PublicKeyAlgorithm)
			assert.Equal(t, test.expectedSigAlgo, crt.SignatureAlgorithm)

			if test.expectedPublicKeyAlgorithm == stdx509.MLDSA {
				// ML-DSA certificate uses the same parameter set as the CA
				assert.Equal(t, intermediate.Crt.PublicKey.(*mldsa.PublicKey).Parameters(), crt.PublicKey.(*mldsa.PublicKey).Parameters()) //nolint:forcetypeassert,errcheck
			}
		})
	}
}
