// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509

import (
	"crypto/tls"
	"fmt"
)

// KeyPair represents a certificate and key pair.
type KeyPair struct {
	*tls.Certificate

	CrtPEM []byte
	KeyPEM []byte
}

// NewKeyPair generates a certificate signed by the provided CA, and a private
// key. The certifcate and private key are then used to create a
// tls.X509KeyPair.
func NewKeyPair(ca *CertificateAuthority, setters ...Option) (*KeyPair, error) {
	// the key type (and the ML-DSA parameter set) of the certificate matches the key of the CA
	//
	// note: for the ECDSA CA, certificate generated will always be ECDSA-P256-SHA256
	csr, identity, err := NewCSRAndIdentityFromCA(ca.Crt, setters...)
	if err != nil {
		return nil, fmt.Errorf("failed to create CSR and identity: %w", err)
	}

	crt, err := NewCertificateFromCSRBytes(ca.CrtPEM, ca.KeyPEM, csr.X509CertificateRequestPEM, setters...)
	if err != nil {
		return nil, fmt.Errorf("failed to create new certificate: %w", err)
	}

	x509KeyPair, err := tls.X509KeyPair(crt.X509CertificatePEM, identity.Key)
	if err != nil {
		return nil, err
	}

	keypair := &KeyPair{
		Certificate: &x509KeyPair,
		CrtPEM:      crt.X509CertificatePEM,
		KeyPEM:      identity.Key,
	}

	return keypair, nil
}
