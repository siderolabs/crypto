// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509

import (
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"time"
)

// Options is the functional options struct.
//
//nolint:govet
type Options struct {
	CommonName         string
	Organizations      []string
	SignatureAlgorithm x509.SignatureAlgorithm
	IPAddresses        []net.IP
	DNSNames           []string
	URIs               []*url.URL
	Bits               int
	Curve              elliptic.Curve // ECDSA curve, nil selects the default P-256
	NotAfter           time.Time
	NotBefore          time.Time
	KeyUsage           x509.KeyUsage
	ExtKeyUsage        []x509.ExtKeyUsage

	// UnknownExtKeyUsage is a list of custom extended key usage OIDs (not covered by ExtKeyUsage constants).
	UnknownExtKeyUsage []asn1.ObjectIdentifier

	// Used with CSR signing process to override fields in the certificate subject.
	OverrideSubject func(*pkix.Name)
}

// Option is the functional option func.
type Option func(*Options)

// CommonName sets the common name of the certificate.
func CommonName(o string) Option {
	return func(opts *Options) {
		opts.CommonName = o
	}
}

// Organization sets the subject organizations of the certificate.
func Organization(o ...string) Option {
	return func(opts *Options) {
		opts.Organizations = o
	}
}

// SignatureAlgorithm sets the hash algorithm used to sign the SSL certificate.
func SignatureAlgorithm(o x509.SignatureAlgorithm) Option {
	return func(opts *Options) {
		opts.SignatureAlgorithm = o
	}
}

// IPAddresses sets the value for the IP addresses in Subject Alternate Name of
// the certificate.
func IPAddresses(o []net.IP) Option {
	return func(opts *Options) {
		opts.IPAddresses = o
	}
}

// DNSNames sets the value for the DNS Names in Subject Alternate Name of
// the certificate.
func DNSNames(o []string) Option {
	return func(opts *Options) {
		opts.DNSNames = o
	}
}

// URIs sets the value for the URIs in Subject Alternate Name of
// the certificate.
//
// When signing a CSR, URIs from the CSR are never copied to the certificate,
// only the URIs set via this option are used.
func URIs(o []*url.URL) Option {
	return func(opts *Options) {
		opts.URIs = o
	}
}

// Bits sets the bit size of the RSA key pair.
func Bits(o int) Option {
	return func(opts *Options) {
		opts.Bits = o
	}
}

// KeyUsage sets the bitmap of the KeyUsage* constants.
func KeyUsage(o x509.KeyUsage) Option {
	return func(opts *Options) {
		opts.KeyUsage = o
	}
}

// ExtKeyUsage sets the ExtKeyUsage* constants.
func ExtKeyUsage(o []x509.ExtKeyUsage) Option {
	return func(opts *Options) {
		opts.ExtKeyUsage = o
	}
}

// UnknownExtKeyUsage sets the custom extended key usage OIDs, which are not covered by ExtKeyUsage* constants.
//
// When signing a CSR, extended key usages are always set by the signer, and never copied from the CSR.
func UnknownExtKeyUsage(o []asn1.ObjectIdentifier) Option {
	return func(opts *Options) {
		opts.UnknownExtKeyUsage = o
	}
}

// RSA sets a flag for indicating that the requested operation should be
// performed under the context of RSA-SHA512 instead of the default Ed25519.
func RSA(o bool) Option {
	return func(opts *Options) {
		if o {
			opts.SignatureAlgorithm = x509.SHA512WithRSA
		}
	}
}

// ECDSA sets a flag for indicating that the requested operation should be
// performed under the context of ECDSA P-256 with SHA-256 instead of the default Ed25519.
//
// Other curves can be selected with ECDSACurve; the option applied last wins.
func ECDSA(o bool) Option {
	return func(opts *Options) {
		if o {
			opts.Curve = nil
			opts.SignatureAlgorithm = x509.ECDSAWithSHA256
		}
	}
}

// ECDSASHA512 sets a flag for indicating that the requested operation should be
// performed under the context of ECDSA P-256 with SHA512 instead of the default Ed25519.
//
// Note: this is only used for compatibility with previous version of the library,
// new code should always use ECDSA(true).
func ECDSASHA512(o bool) Option {
	return func(opts *Options) {
		if o {
			opts.Curve = nil
			opts.SignatureAlgorithm = x509.ECDSAWithSHA512
		}
	}
}

// MLDSA sets a flag for indicating that the requested operation should be
// performed under the context of post-quantum ML-DSA-44 (FIPS 204) instead of the default Ed25519.
//
// Other ML-DSA parameter sets can be selected with SignatureAlgorithm(x509.MLDSA65)
// or SignatureAlgorithm(x509.MLDSA87).
func MLDSA(o bool) Option {
	return func(opts *Options) {
		if o {
			opts.SignatureAlgorithm = x509.MLDSA44
		}
	}
}

// ECDSACurve sets a flag for indicating that the requested operation should be
// performed under the context of ECDSA with the specified curve instead of the default Ed25519.
//
// Supported curves are P-256 (signed with SHA-256), P-384 (signed with SHA-384) and P-521 (signed with SHA-512),
// nil curve selects the default P-256.
//
// The option sets both the curve and the matching signature algorithm, so it overrides
// (and is overridden by) ECDSA and ECDSASHA512, the option applied last wins.
// The SignatureAlgorithm option applied afterwards changes only the hash:
// a certificate authority can't be created with the hash weaker than the curve.
//
// The curve applies to the keys generated standalone, and to the self-signed certificate authority.
// The keys generated for a certificate authority (NewKeyPair, NewCSRAndIdentityFromCA, NewCertificateAndKey)
// always use the curve of the ECDSA certificate authority: the option is not required there,
// and it is rejected if it doesn't match.
func ECDSACurve(c elliptic.Curve) Option {
	return func(opts *Options) {
		opts.Curve = c

		algo, err := ecdsaSignatureAlgorithm(c)
		if err != nil {
			// unsupported curve: generating a key, a certificate authority or a certificate fails with an error
			algo = x509.ECDSAWithSHA256
		}

		opts.SignatureAlgorithm = algo
	}
}

// NotAfter sets the validity bound describing when a certificate expires.
func NotAfter(o time.Time) Option {
	return func(opts *Options) {
		opts.NotAfter = o
	}
}

// NotBefore sets the validity bound describing when a certificate becomes valid.
func NotBefore(o time.Time) Option {
	return func(opts *Options) {
		opts.NotBefore = o
	}
}

// OverrideSubject sets the option to override fields in the certificate subject when signing a CSR.
func OverrideSubject(f func(*pkix.Name)) Option {
	return func(opts *Options) {
		opts.OverrideSubject = f
	}
}

// WithCopyOptions copies the provided options to the Options struct.
func WithCopyOptions(opts *Options) Option {
	return func(o *Options) {
		*o = *opts // Copy the provided options into the current options
	}
}

// NewDefaultOptions initializes the Options struct with default values.
func NewDefaultOptions(setters ...Option) *Options {
	opts := &Options{
		SignatureAlgorithm: x509.PureEd25519,
		IPAddresses:        []net.IP{},
		DNSNames:           []string{},
		Bits:               4096,
		NotAfter:           time.Now().Add(DefaultCertificateValidityDuration),
		NotBefore:          time.Now(),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
	}

	for _, setter := range setters {
		setter(opts)
	}

	return opts
}
