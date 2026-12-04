// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tls_test

import (
	"crypto/elliptic"
	stdx509 "crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/crypto/tls"
	"github.com/siderolabs/crypto/x509"
)

type caGenerator struct {
	ca *x509.CertificateAuthority
}

// Identity implements tls.Generator interface.
func (g caGenerator) Identity(csr *x509.CertificateSigningRequest) ([]byte, []byte, error) {
	crt, err := x509.NewCertificateFromCSRBytes(g.ca.CrtPEM, g.ca.KeyPEM, csr.X509CertificateRequestPEM)
	if err != nil {
		return nil, nil, err
	}

	return g.ca.CrtPEM, crt.X509CertificatePEM, nil
}

func TestRenewingCertificateProviderKeyType(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		caOpts  []x509.Option
		csrOpts []x509.Option

		expectedPublicKeyAlgorithm stdx509.PublicKeyAlgorithm
		expectedSigAlgo            stdx509.SignatureAlgorithm
	}{
		{
			name:                       "default Ed25519",
			expectedPublicKeyAlgorithm: stdx509.Ed25519,
			expectedSigAlgo:            stdx509.PureEd25519,
		},
		{
			name:                       "default Ed25519, ML-DSA CA",
			caOpts:                     []x509.Option{x509.MLDSA(true)},
			expectedPublicKeyAlgorithm: stdx509.Ed25519,
			expectedSigAlgo:            stdx509.MLDSA44,
		},
		{
			name:                       "ML-DSA-44, ML-DSA CA",
			caOpts:                     []x509.Option{x509.MLDSA(true)},
			csrOpts:                    []x509.Option{x509.MLDSA(true)},
			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSigAlgo:            stdx509.MLDSA44,
		},
		{
			name:                       "ML-DSA-65, ML-DSA-87 CA",
			caOpts:                     []x509.Option{x509.SignatureAlgorithm(stdx509.MLDSA87)},
			csrOpts:                    []x509.Option{x509.SignatureAlgorithm(stdx509.MLDSA65)},
			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSigAlgo:            stdx509.MLDSA87,
		},
		{
			name:                       "ML-DSA-44, Ed25519 CA",
			csrOpts:                    []x509.Option{x509.MLDSA(true)},
			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSigAlgo:            stdx509.PureEd25519,
		},
		{
			name:                       "ECDSA P-384, ECDSA P-521 CA",
			caOpts:                     []x509.Option{x509.ECDSACurve(elliptic.P521())},
			csrOpts:                    []x509.Option{x509.ECDSACurve(elliptic.P384())},
			expectedPublicKeyAlgorithm: stdx509.ECDSA,
			expectedSigAlgo:            stdx509.ECDSAWithSHA512,
		},
		{
			name:                       "ECDSA, Ed25519 CA",
			csrOpts:                    []x509.Option{x509.ECDSA(true)},
			expectedPublicKeyAlgorithm: stdx509.ECDSA,
			expectedSigAlgo:            stdx509.PureEd25519,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ca, err := x509.NewSelfSignedCertificateAuthority(test.caOpts...)
			require.NoError(t, err)

			provider, err := tls.NewRenewingCertificateProvider(caGenerator{ca: ca}, append([]x509.Option{x509.CommonName("test")}, test.csrOpts...)...)
			require.NoError(t, err)

			cert, err := provider.GetCertificate(nil)
			require.NoError(t, err)
			require.NotEmpty(t, cert.Certificate)

			leaf, err := stdx509.ParseCertificate(cert.Certificate[0])
			require.NoError(t, err)

			assert.Equal(t, test.expectedPublicKeyAlgorithm, leaf.PublicKeyAlgorithm)
			assert.Equal(t, test.expectedSigAlgo, leaf.SignatureAlgorithm)
			require.NoError(t, leaf.CheckSignatureFrom(ca.Crt))
		})
	}
}
