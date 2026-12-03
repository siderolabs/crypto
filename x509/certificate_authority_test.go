// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509_test

import (
	"crypto/tls"
	stdx509 "crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/crypto/x509"
)

func TestNewCertificateAuthority(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string

		opts []x509.Option

		expectedPublicKeyAlgorithm stdx509.PublicKeyAlgorithm
		expectedSignatureAlgorithm stdx509.SignatureAlgorithm
	}{
		{
			name: "Ed25519",
			opts: nil,

			expectedPublicKeyAlgorithm: stdx509.Ed25519,
			expectedSignatureAlgorithm: stdx509.PureEd25519,
		},
		{
			name: "RSA",
			opts: []x509.Option{
				x509.RSA(true),
			},

			expectedPublicKeyAlgorithm: stdx509.RSA,
			expectedSignatureAlgorithm: stdx509.SHA512WithRSA,
		},
		{
			name: "ECDSA",
			opts: []x509.Option{
				x509.ECDSA(true),
			},

			expectedPublicKeyAlgorithm: stdx509.ECDSA,
			expectedSignatureAlgorithm: stdx509.ECDSAWithSHA256,
		},
		{
			name: "ECDSA-SHA512",
			opts: []x509.Option{
				x509.ECDSASHA512(true),
			},

			expectedPublicKeyAlgorithm: stdx509.ECDSA,
			expectedSignatureAlgorithm: stdx509.ECDSAWithSHA512,
		},
		{
			name: "ML-DSA-44",
			opts: []x509.Option{
				x509.MLDSA(true),
			},

			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSignatureAlgorithm: stdx509.MLDSA44,
		},
		{
			name: "ML-DSA-65",
			opts: []x509.Option{
				x509.SignatureAlgorithm(stdx509.MLDSA65),
			},

			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSignatureAlgorithm: stdx509.MLDSA65,
		},
		{
			name: "ML-DSA-87",
			opts: []x509.Option{
				x509.SignatureAlgorithm(stdx509.MLDSA87),
			},

			expectedPublicKeyAlgorithm: stdx509.MLDSA,
			expectedSignatureAlgorithm: stdx509.MLDSA87,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ca, err := x509.NewSelfSignedCertificateAuthority(test.opts...)
			require.NoError(t, err)

			crt, err := x509.NewCertificateAndKey(ca.Crt, ca.Key)
			require.NoError(t, err)

			_, err = tls.X509KeyPair(crt.Crt, crt.Key)
			require.NoError(t, err)

			leaf, err := crt.GetCert()
			require.NoError(t, err)

			assert.Equal(t, test.expectedPublicKeyAlgorithm, leaf.PublicKeyAlgorithm)
			require.NoError(t, leaf.CheckSignatureFrom(ca.Crt))

			if test.expectedPublicKeyAlgorithm == stdx509.MLDSA {
				// ML-DSA certificate uses the same parameter set as the CA
				assert.Equal(t, test.expectedSignatureAlgorithm, leaf.SignatureAlgorithm)
			}

			// round-trip CA via PEM
			ca2, err := x509.NewCertificateAuthorityFromCertificateAndKey(x509.NewCertificateAndKeyFromCertificateAuthority(ca))
			require.NoError(t, err)

			assert.IsType(t, ca.Key, ca2.Key)

			assert.Equal(t, test.expectedPublicKeyAlgorithm, ca.Crt.PublicKeyAlgorithm)
			assert.Equal(t, test.expectedSignatureAlgorithm, ca.Crt.SignatureAlgorithm)
		})
	}
}

func TestMLDSACertificateAuthorityParameters(t *testing.T) {
	t.Parallel()

	for _, test := range []struct { //nolint:govet
		name string

		templateSigAlgo stdx509.SignatureAlgorithm
		opts            *x509.Options

		expectedSigAlgo stdx509.SignatureAlgorithm
	}{
		{
			name:            "template wins over default options",
			templateSigAlgo: stdx509.MLDSA65,
			opts:            x509.NewDefaultOptions(),
			expectedSigAlgo: stdx509.MLDSA65,
		},
		{
			name:            "template wins over options",
			templateSigAlgo: stdx509.MLDSA87,
			opts:            x509.NewDefaultOptions(x509.MLDSA(true)),
			expectedSigAlgo: stdx509.MLDSA87,
		},
		{
			name:            "nil options",
			templateSigAlgo: stdx509.MLDSA65,
			expectedSigAlgo: stdx509.MLDSA65,
		},
		{
			name:            "fallback to options",
			opts:            x509.NewDefaultOptions(x509.SignatureAlgorithm(stdx509.MLDSA87)),
			expectedSigAlgo: stdx509.MLDSA87,
		},
		{
			name:            "fallback to ML-DSA-44",
			expectedSigAlgo: stdx509.MLDSA44,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			serialNumber, err := x509.NewSerialNumber()
			require.NoError(t, err)

			ca, err := x509.MLDSACertificateAuthority(&stdx509.Certificate{
				SerialNumber:          serialNumber,
				SignatureAlgorithm:    test.templateSigAlgo,
				NotBefore:             time.Now(),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageDigitalSignature,
			}, test.opts)
			require.NoError(t, err)

			assert.Equal(t, stdx509.MLDSA, ca.Crt.PublicKeyAlgorithm)
			assert.Equal(t, test.expectedSigAlgo, ca.Crt.SignatureAlgorithm)
		})
	}
}

func TestMLDSACertificateAuthorityWrongSignatureAlgorithm(t *testing.T) {
	t.Parallel()

	for _, sigAlgo := range []stdx509.SignatureAlgorithm{
		stdx509.PureEd25519,
		stdx509.ECDSAWithSHA256,
		stdx509.SHA512WithRSA,
	} {
		t.Run(sigAlgo.String(), func(t *testing.T) {
			t.Parallel()

			serialNumber, err := x509.NewSerialNumber()
			require.NoError(t, err)

			_, err = x509.MLDSACertificateAuthority(&stdx509.Certificate{
				SerialNumber:          serialNumber,
				SignatureAlgorithm:    sigAlgo,
				NotBefore:             time.Now(),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageDigitalSignature,
			}, x509.NewDefaultOptions(x509.MLDSA(true)))
			require.Error(t, err)

			assert.EqualError(t, err, "unsupported signature algorithm for ML-DSA CA: "+sigAlgo.String())
		})
	}
}
