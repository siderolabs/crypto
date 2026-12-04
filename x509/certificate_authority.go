// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
)

// CertificateAuthority represents a CA.
type CertificateAuthority struct {
	Crt    *x509.Certificate
	CrtPEM []byte
	Key    any
	KeyPEM []byte
}

// NewSelfSignedCertificateAuthority creates a self-signed CA configured for
// server and client authentication.
func NewSelfSignedCertificateAuthority(setters ...Option) (*CertificateAuthority, error) {
	opts := NewDefaultOptions(setters...)

	serialNumber, err := NewSerialNumber()
	if err != nil {
		return nil, err
	}

	skID, err := NewSubjectKeyID()
	if err != nil {
		return nil, fmt.Errorf("failed to create subject key identifier: %w", err)
	}

	crt := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: opts.Organizations,
		},
		SubjectKeyId:          skID,
		SignatureAlgorithm:    opts.SignatureAlgorithm,
		NotBefore:             opts.NotBefore,
		NotAfter:              opts.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		IPAddresses: opts.IPAddresses,
		DNSNames:    opts.DNSNames,
	}

	switch opts.SignatureAlgorithm { //nolint:exhaustive
	case x509.SHA512WithRSA, x509.SHA384WithRSA, x509.SHA256WithRSA:
		return RSACertificateAuthority(crt, opts)
	case x509.PureEd25519:
		return Ed25519CertificateAuthority(crt)
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return ECDSACertificateAuthority(crt, WithCopyOptions(opts))
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return MLDSACertificateAuthority(crt, opts)
	default:
		return nil, fmt.Errorf("unsupported signature algorithm")
	}
}

// NewCertificateAuthorityFromCertificateAndKey builds CertificateAuthority from PEMEncodedCertificateAndKey.
func NewCertificateAuthorityFromCertificateAndKey(p *PEMEncodedCertificateAndKey) (*CertificateAuthority, error) {
	ca := &CertificateAuthority{
		CrtPEM: p.Crt,
		KeyPEM: p.Key,
	}

	var err error

	ca.Crt, err = p.GetCert()
	if err != nil {
		return nil, err
	}

	ca.Key, err = p.GetKey()
	if err != nil {
		return nil, err
	}

	return ca, nil
}

// RSACertificateAuthority creates an RSA CA.
func RSACertificateAuthority(template *x509.Certificate, opts *Options) (*CertificateAuthority, error) {
	key, err := NewRSAKey(WithCopyOptions(opts))
	if err != nil {
		return nil, err
	}

	crtDER, err := x509.CreateCertificate(rand.Reader, template, template, key.keyRSA.Public(), key.keyRSA)
	if err != nil {
		return nil, err
	}

	crt, err := x509.ParseCertificate(crtDER)
	if err != nil {
		return nil, err
	}

	crtPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeCertificate,
		Bytes: crtDER,
	})

	ca := &CertificateAuthority{
		Crt:    crt,
		CrtPEM: crtPEM,
		Key:    key.keyRSA,
		KeyPEM: key.KeyPEM,
	}

	return ca, nil
}

// ECDSACertificateAuthority creates an ECDSA CA.
//
// The curve is selected by the ECDSACurve option, defaulting to P-256.
// The template signature algorithm should be either left unset (the hash matching the curve is used),
// or set to one of the ECDSA algorithms with the hash at least as strong as the curve.
func ECDSACertificateAuthority(template *x509.Certificate, setters ...Option) (*CertificateAuthority, error) {
	curve, algo, err := supportedECDSACurve(NewDefaultOptions(setters...).Curve)
	if err != nil {
		return nil, fmt.Errorf("failed to create new ECDSA key: %w", err)
	}

	switch template.SignatureAlgorithm { //nolint:exhaustive
	case x509.UnknownSignatureAlgorithm:
		// the hash matching the curve is selected when the certificate is created
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		// ECDSA signature algorithms are declared in the order of the hash strength
		if template.SignatureAlgorithm < algo {
			return nil, fmt.Errorf(
				"signature algorithm %s is too weak for ECDSA %s CA, expected at least %s",
				template.SignatureAlgorithm, curve.Params().Name, algo,
			)
		}
	default:
		return nil, fmt.Errorf("unsupported signature algorithm for ECDSA CA: %s", template.SignatureAlgorithm)
	}

	key, err := newECDSAKey(curve)
	if err != nil {
		return nil, fmt.Errorf("failed to create new ECDSA key: %w", err)
	}

	crtDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.keyEC.PublicKey, key.keyEC)
	if err != nil {
		return nil, err
	}

	crt, err := x509.ParseCertificate(crtDER)
	if err != nil {
		return nil, err
	}

	crtPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeCertificate,
		Bytes: crtDER,
	})

	ca := &CertificateAuthority{
		Crt:    crt,
		CrtPEM: crtPEM,
		Key:    key.keyEC,
		KeyPEM: key.GetPrivateKeyPEM(),
	}

	return ca, nil
}

// Ed25519CertificateAuthority creates an Ed25519 CA.
func Ed25519CertificateAuthority(template *x509.Certificate) (*CertificateAuthority, error) {
	key, err := NewEd25519Key()
	if err != nil {
		return nil, fmt.Errorf("failed to create new Ed25519 key: %w", err)
	}

	crtDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create Ed25519 CA certificate: %w", err)
	}

	crt, err := x509.ParseCertificate(crtDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Ed25519 CA certificate: %w", err)
	}

	crtPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeCertificate,
		Bytes: crtDER,
	})

	ca := &CertificateAuthority{
		Crt:    crt,
		CrtPEM: crtPEM,
		Key:    key.PrivateKey,
		KeyPEM: key.PrivateKeyPEM,
	}

	return ca, nil
}

// MLDSACertificateAuthority creates an ML-DSA CA.
//
// The ML-DSA parameter set is selected by the signature algorithm of the template,
// falling back to the SignatureAlgorithm option (opts might be nil), and to ML-DSA-44.
// The template signature algorithm should be either left unset, or set to one of the ML-DSA algorithms.
func MLDSACertificateAuthority(template *x509.Certificate, opts *Options) (*CertificateAuthority, error) {
	params, ok := mldsaParametersFromSignatureAlgorithm(template.SignatureAlgorithm)
	if !ok && template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return nil, fmt.Errorf("unsupported signature algorithm for ML-DSA CA: %s", template.SignatureAlgorithm)
	}

	if !ok && opts != nil {
		params, ok = mldsaParametersFromSignatureAlgorithm(opts.SignatureAlgorithm)
	}

	if !ok {
		params = mldsa.MLDSA44()
	}

	key, err := newMLDSAKey(params)
	if err != nil {
		return nil, fmt.Errorf("failed to create new ML-DSA key: %w", err)
	}

	crtDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-DSA CA certificate: %w", err)
	}

	crt, err := x509.ParseCertificate(crtDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ML-DSA CA certificate: %w", err)
	}

	crtPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeCertificate,
		Bytes: crtDER,
	})

	ca := &CertificateAuthority{
		Crt:    crt,
		CrtPEM: crtPEM,
		Key:    key.PrivateKey,
		KeyPEM: key.PrivateKeyPEM,
	}

	return ca, nil
}
