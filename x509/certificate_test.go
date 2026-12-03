// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509_test

import (
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/siderolabs/crypto/x509"
)

func TestPEMEncodedCertificate(t *testing.T) {
	t.Parallel()

	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSA(true))
	require.NoError(t, err)

	pemEncoded := &x509.PEMEncodedCertificate{
		Crt: ca.CrtPEM,
	}

	marshaled, err := yaml.Marshal(pemEncoded)
	require.NoError(t, err)

	var decoded x509.PEMEncodedCertificate

	require.NoError(t, yaml.Unmarshal(marshaled, &decoded))

	assert.Equal(t, ca.CrtPEM, decoded.Crt)

	decodedCert, err := decoded.GetCert()
	require.NoError(t, err)

	assert.True(t, decodedCert.Equal(ca.Crt))
}

func TestNewCertificateFromCSR(t *testing.T) {
	t.Parallel()

	ca, err := x509.NewSelfSignedCertificateAuthority(x509.ECDSA(true))
	require.NoError(t, err)

	csr, _, err := x509.NewECDSACSRAndIdentity(x509.Organization("os:admin"))
	require.NoError(t, err)

	// sign the CSR usual way
	crt1, err := x509.NewCertificateFromCSRBytes(ca.CrtPEM, ca.KeyPEM, csr.X509CertificateRequestPEM)
	require.NoError(t, err)

	// sign the CSR with overrides
	crt2, err := x509.NewCertificateFromCSRBytes(ca.CrtPEM, ca.KeyPEM, csr.X509CertificateRequestPEM,
		x509.OverrideSubject(func(subject *pkix.Name) {
			subject.Organization = nil
		}),
	)
	require.NoError(t, err)

	assert.Equal(t, []string{"os:admin"}, crt1.X509Certificate.Subject.Organization)
	assert.Equal(t, []string(nil), crt2.X509Certificate.Subject.Organization)
}

func TestNewCertificateFromCSRMixedKeyTypes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		caOpt   x509.Option
		newCSR  func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error)
		sigAlgo stdx509.SignatureAlgorithm
	}{
		{
			name:  "ML-DSA-44 CSR, ML-DSA-65 CA",
			caOpt: x509.SignatureAlgorithm(stdx509.MLDSA65),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity(x509.MLDSA(true))
			},
			sigAlgo: stdx509.MLDSA65,
		},
		{
			name:  "ML-DSA-87 CSR, ML-DSA-44 CA",
			caOpt: x509.MLDSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity(x509.SignatureAlgorithm(stdx509.MLDSA87))
			},
			sigAlgo: stdx509.MLDSA44,
		},
		{
			name:  "ML-DSA CSR, Ed25519 CA",
			caOpt: x509.SignatureAlgorithm(stdx509.PureEd25519),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity()
			},
			sigAlgo: stdx509.PureEd25519,
		},
		{
			name:  "ML-DSA CSR, ECDSA CA",
			caOpt: x509.ECDSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity()
			},
			sigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:  "Ed25519 CSR, ML-DSA CA",
			caOpt: x509.MLDSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewEd25519CSRAndIdentity()
			},
			sigAlgo: stdx509.MLDSA44,
		},
		{
			name:  "ML-DSA CSR, RSA CA",
			caOpt: x509.RSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewMLDSACSRAndIdentity()
			},
			sigAlgo: stdx509.SHA512WithRSA,
		},
		{
			name:  "Ed25519 CSR, ECDSA CA",
			caOpt: x509.ECDSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewEd25519CSRAndIdentity()
			},
			sigAlgo: stdx509.ECDSAWithSHA256,
		},
		{
			name:  "Ed25519 CSR, RSA CA",
			caOpt: x509.RSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewEd25519CSRAndIdentity()
			},
			sigAlgo: stdx509.SHA512WithRSA,
		},
		{
			name:  "ECDSA CSR, Ed25519 CA",
			caOpt: x509.SignatureAlgorithm(stdx509.PureEd25519),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewECDSACSRAndIdentity()
			},
			sigAlgo: stdx509.PureEd25519,
		},
		{
			name:  "RSA CSR, ECDSA CA",
			caOpt: x509.ECDSA(true),
			newCSR: func() (*x509.CertificateSigningRequest, *x509.PEMEncodedCertificateAndKey, error) {
				return x509.NewRSACSRAndIdentity()
			},
			sigAlgo: stdx509.ECDSAWithSHA256,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ca, err := x509.NewSelfSignedCertificateAuthority(test.caOpt)
			require.NoError(t, err)

			csr, _, err := test.newCSR()
			require.NoError(t, err)

			crt, err := x509.NewCertificateFromCSRBytes(ca.CrtPEM, ca.KeyPEM, csr.X509CertificateRequestPEM)
			require.NoError(t, err)

			assert.Equal(t, test.sigAlgo, crt.X509Certificate.SignatureAlgorithm)
			require.NoError(t, crt.X509Certificate.CheckSignatureFrom(ca.Crt))
		})
	}
}
