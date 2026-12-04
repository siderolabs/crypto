// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x509

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
)

// Ed25519Key represents an Ed25519 key.
type Ed25519Key struct {
	PublicKey     ed25519.PublicKey
	PrivateKey    ed25519.PrivateKey
	PublicKeyPEM  []byte
	PrivateKeyPEM []byte
}

// RSAKey represents an RSA key.
type RSAKey struct {
	keyRSA       *rsa.PrivateKey
	KeyPEM       []byte
	PublicKeyPEM []byte
}

// ECDSAKey represents an ECDSA key.
type ECDSAKey struct {
	keyEC        *ecdsa.PrivateKey
	KeyPEM       []byte
	PublicKeyPEM []byte
}

// MLDSAKey represents an ML-DSA (FIPS 204) key.
//
// The private key is PEM-encoded as PKCS #8 in the seed-only format (RFC 9881),
// and the public key as PKIX.
type MLDSAKey struct {
	PublicKey     *mldsa.PublicKey
	PrivateKey    *mldsa.PrivateKey
	PublicKeyPEM  []byte
	PrivateKeyPEM []byte
}

// Key is a common interface implemented by RSAKey, ECDSAKey, Ed25519Key and MLDSAKey.
type Key interface {
	GetPrivateKeyPEM() []byte
	GetPublicKeyPEM() []byte
}

// PEMEncodedKey represents a PEM encoded private key.
type PEMEncodedKey struct {
	Key []byte `json:"Key"`
}

// NewECDSAKey generates an ECDSA key pair.
//
// The curve is selected by the ECDSACurve option, defaulting to P-256.
func NewECDSAKey(opts ...Option) (*ECDSAKey, error) {
	o := NewDefaultOptions(opts...)

	return newECDSAKey(o.Curve)
}

// newECDSAKey generates an ECDSA key pair on the curve, nil curve selects P-256.
func newECDSAKey(curve elliptic.Curve) (*ECDSAKey, error) {
	curve, _, err := supportedECDSACurve(curve)
	if err != nil {
		return nil, err
	}

	keyEC, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}

	keyBytes, err := x509.MarshalECPrivateKey(keyEC)
	if err != nil {
		return nil, err
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(keyEC.Public())
	if err != nil {
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeECPrivate,
		Bytes: keyBytes,
	})

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeECPublic,
		Bytes: publicKeyBytes,
	})

	key := &ECDSAKey{
		keyEC:        keyEC,
		KeyPEM:       keyPEM,
		PublicKeyPEM: publicKeyPEM,
	}

	return key, nil
}

// supportedECDSACurve resolves the curve to one of the supported named curves,
// and returns the signature algorithm matching the strength of the curve.
//
// Only curves usable for TLS 1.3 certificates are supported: P-256, P-384 and P-521.
// Nil curve selects the default P-256. The curve is matched by its parameters,
// so any representation of a supported curve (e.g. *elliptic.CurveParams) is accepted.
func supportedECDSACurve(curve elliptic.Curve) (elliptic.Curve, x509.SignatureAlgorithm, error) {
	if curve == nil {
		return elliptic.P256(), x509.ECDSAWithSHA256, nil
	}

	params := curve.Params()

	for _, supported := range []struct {
		curve elliptic.Curve
		algo  x509.SignatureAlgorithm
	}{
		{elliptic.P256(), x509.ECDSAWithSHA256},
		{elliptic.P384(), x509.ECDSAWithSHA384},
		{elliptic.P521(), x509.ECDSAWithSHA512},
	} {
		if curve == supported.curve || sameCurveParams(params, supported.curve.Params()) {
			return supported.curve, supported.algo, nil
		}
	}

	var name string

	if params != nil {
		name = params.Name
	}

	return nil, x509.UnknownSignatureAlgorithm, fmt.Errorf("unsupported ECDSA curve: %q", name)
}

// sameCurveParams checks whether the (untrusted) parameters describe the named curve.
func sameCurveParams(params, named *elliptic.CurveParams) bool {
	if params == nil || params.Name != named.Name || params.BitSize != named.BitSize {
		return false
	}

	for _, pair := range [][2]*big.Int{
		{params.P, named.P},
		{params.N, named.N},
		{params.B, named.B},
		{params.Gx, named.Gx},
		{params.Gy, named.Gy},
	} {
		if pair[0] == nil || pair[0].Cmp(pair[1]) != 0 {
			return false
		}
	}

	return true
}

// ecdsaSignatureAlgorithm returns the signature algorithm matching the strength of the ECDSA curve.
func ecdsaSignatureAlgorithm(curve elliptic.Curve) (x509.SignatureAlgorithm, error) {
	_, algo, err := supportedECDSACurve(curve)

	return algo, err
}

// ecdsaCurveForCA returns the curve for a key issued by the CA with the specified curve:
// the same curve for supported curves, and P-256 otherwise.
//
// The key always follows the CA, so the curve requested explicitly with the ECDSACurve option
// is rejected if it is not supported, or if it doesn't match.
func ecdsaCurveForCA(caCurve elliptic.Curve, setters ...Option) (elliptic.Curve, error) {
	curve, _, err := supportedECDSACurve(caCurve)
	if err != nil {
		curve = elliptic.P256()
	}

	opts := NewDefaultOptions(setters...)
	if opts.Curve == nil {
		return curve, nil
	}

	requested, _, err := supportedECDSACurve(opts.Curve)
	if err != nil {
		return nil, err
	}

	if requested != curve {
		return nil, fmt.Errorf(
			"requested ECDSA curve %s doesn't match the curve %s used for the certificate authority",
			requested.Params().Name, curve.Params().Name,
		)
	}

	return curve, nil
}

// GetPrivateKeyPEM implements Key interface.
func (k *ECDSAKey) GetPrivateKeyPEM() []byte {
	return k.KeyPEM
}

// GetPublicKeyPEM implements Key interface.
func (k *ECDSAKey) GetPublicKeyPEM() []byte {
	return k.PublicKeyPEM
}

// NewEd25519Key generates an Ed25519 key pair.
func NewEd25519Key() (*Ed25519Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}

	privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeEd25519Public,
		Bytes: pubBytes,
	})

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeEd25519Private,
		Bytes: privBytes,
	})

	key := &Ed25519Key{
		PublicKey:     pub,
		PrivateKey:    priv,
		PublicKeyPEM:  pubPEM,
		PrivateKeyPEM: privPEM,
	}

	return key, nil
}

// GetPrivateKeyPEM implements Key interface.
func (k *Ed25519Key) GetPrivateKeyPEM() []byte {
	return k.PrivateKeyPEM
}

// GetPublicKeyPEM implements Key interface.
func (k *Ed25519Key) GetPublicKeyPEM() []byte {
	return k.PublicKeyPEM
}

// NewRSAKey generates an RSA key pair.
func NewRSAKey(opts ...Option) (*RSAKey, error) {
	o := NewDefaultOptions(opts...)

	keyRSA, err := rsa.GenerateKey(rand.Reader, o.Bits)
	if err != nil {
		return nil, err
	}

	keyBytes := x509.MarshalPKCS1PrivateKey(keyRSA)

	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeRSAPrivate,
		Bytes: keyBytes,
	})

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&keyRSA.PublicKey)
	if err != nil {
		return nil, err
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeRSAPublic,
		Bytes: publicKeyBytes,
	})

	key := &RSAKey{
		keyRSA:       keyRSA,
		KeyPEM:       keyPEM,
		PublicKeyPEM: publicKeyPEM,
	}

	return key, nil
}

// GetPrivateKeyPEM implements Key interface.
func (k *RSAKey) GetPrivateKeyPEM() []byte {
	return k.KeyPEM
}

// GetPublicKeyPEM implements Key interface.
func (k *RSAKey) GetPublicKeyPEM() []byte {
	return k.PublicKeyPEM
}

// NewMLDSAKey generates an ML-DSA key pair.
//
// The parameter set is selected by the SignatureAlgorithm option (x509.MLDSA44, x509.MLDSA65 or x509.MLDSA87);
// for any other signature algorithm ML-DSA-44 is used.
func NewMLDSAKey(opts ...Option) (*MLDSAKey, error) {
	o := NewDefaultOptions(opts...)

	params, ok := mldsaParametersFromSignatureAlgorithm(o.SignatureAlgorithm)
	if !ok {
		params = mldsa.MLDSA44()
	}

	return newMLDSAKey(params)
}

func newMLDSAKey(params mldsa.Parameters) (*MLDSAKey, error) {
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}

	return newMLDSAKeyFromPrivateKey(priv, nil)
}

// newMLDSAKeyFromPrivateKey builds MLDSAKey from the private key, encoding the private key PEM unless it's provided.
func newMLDSAKeyFromPrivateKey(priv *mldsa.PrivateKey, privPEM []byte) (*MLDSAKey, error) {
	pub := priv.PublicKey()

	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to encode public key: %w", err)
	}

	if privPEM == nil {
		privBytes, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("failed to encode private key: %w", err)
		}

		privPEM = pem.EncodeToMemory(&pem.Block{
			Type:  PEMTypePrivate,
			Bytes: privBytes,
		})
	}

	return &MLDSAKey{
		PublicKey:  pub,
		PrivateKey: priv,
		PublicKeyPEM: pem.EncodeToMemory(&pem.Block{
			Type:  PEMTypePublic,
			Bytes: pubBytes,
		}),
		PrivateKeyPEM: privPEM,
	}, nil
}

// GetPrivateKeyPEM implements Key interface.
func (k *MLDSAKey) GetPrivateKeyPEM() []byte {
	return k.PrivateKeyPEM
}

// GetPublicKeyPEM implements Key interface.
func (k *MLDSAKey) GetPublicKeyPEM() []byte {
	return k.PublicKeyPEM
}

// mldsaParametersFromSignatureAlgorithm returns the ML-DSA parameter set for the signature algorithm.
func mldsaParametersFromSignatureAlgorithm(algo x509.SignatureAlgorithm) (mldsa.Parameters, bool) {
	switch algo { //nolint:exhaustive
	case x509.MLDSA44:
		return mldsa.MLDSA44(), true
	case x509.MLDSA65:
		return mldsa.MLDSA65(), true
	case x509.MLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// mldsaSignatureAlgorithm returns the signature algorithm for the ML-DSA parameter set.
func mldsaSignatureAlgorithm(params mldsa.Parameters) (x509.SignatureAlgorithm, error) {
	switch params {
	case mldsa.MLDSA44():
		return x509.MLDSA44, nil
	case mldsa.MLDSA65():
		return x509.MLDSA65, nil
	case mldsa.MLDSA87():
		return x509.MLDSA87, nil
	default:
		return x509.UnknownSignatureAlgorithm, fmt.Errorf("unsupported ML-DSA parameter set: %s", params)
	}
}

// NewKeyFromFile loads a PEM-encoded key from a file.
func NewKeyFromFile(keyPath string) (*PEMEncodedKey, error) {
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	return &PEMEncodedKey{
		Key: keyBytes,
	}, nil
}

// UnmarshalYAML implements the yaml.Unmarshaler interface for
// PEMEncodedKey. It is expected that the Key is a base64
// encoded string in the YAML file. This function decodes the strings into byte
// slices.
func (p *PEMEncodedKey) UnmarshalYAML(unmarshal func(any) error) error {
	var aux struct {
		Key string `yaml:"key"`
	}

	if err := unmarshal(&aux); err != nil {
		return err
	}

	if aux.Key == Redacted {
		p.Key = []byte(Redacted)
	} else {
		decodedKey, err := base64.StdEncoding.DecodeString(aux.Key)
		if err != nil {
			return err
		}

		p.Key = decodedKey
	}

	return nil
}

// MarshalYAML implements the yaml.Marshaler interface for
// PEMEncodedCertificateAndKey. It is expected that the Crt and Key are a base64
// encoded string in the YAML file. This function encodes the byte slices into
// strings.
func (p *PEMEncodedKey) MarshalYAML() (any, error) {
	var aux struct {
		Key string `yaml:"key"`
	}

	if string(p.Key) == Redacted {
		aux.Key = Redacted
	} else {
		aux.Key = base64.StdEncoding.EncodeToString(p.Key)
	}

	return aux, nil
}

// GetKey parses one of RSAKey, ECDSAKey, Ed25519Key or MLDSAKey.
func (p *PEMEncodedKey) GetKey() (Key, error) { //nolint:ireturn
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	switch block.Type {
	case PEMTypeRSAPrivate:
		return p.GetRSAKey()
	case PEMTypeECPrivate:
		return p.GetECDSAKey()
	case PEMTypeEd25519Private:
		return p.GetEd25519Key()
	case PEMTypePrivate:
		return p.GetPrivateKey()
	default:
		return nil, fmt.Errorf("unsupported key type %q", block.Type)
	}
}

// GetRSAKey parses PEM-encoded RSA key.
func (p *PEMEncodedKey) GetRSAKey() (*RSAKey, error) {
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse RSA key: %w", err)
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encode public key: %w", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeRSAPublic,
		Bytes: publicKeyBytes,
	})

	return &RSAKey{
		keyRSA:       key,
		KeyPEM:       p.Key,
		PublicKeyPEM: publicKeyPEM,
	}, nil
}

// GetPrivateKey parses generic PEM-encoded key.
func (p *PEMEncodedKey) GetPrivateKey() (Key, error) {
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}

	switch key := key.(type) {
	case *rsa.PrivateKey:
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encode public key: %w", err)
		}

		publicKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  PEMTypeRSAPublic,
			Bytes: publicKeyBytes,
		})

		return &RSAKey{
			keyRSA:       key,
			KeyPEM:       p.Key,
			PublicKeyPEM: publicKeyPEM,
		}, nil
	case *ecdsa.PrivateKey:
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return nil, fmt.Errorf("failed to encode public key: %w", err)
		}

		publicKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  PEMTypeECPublic,
			Bytes: publicKeyBytes,
		})

		return &ECDSAKey{
			keyEC:        key,
			KeyPEM:       p.Key,
			PublicKeyPEM: publicKeyPEM,
		}, nil
	case ed25519.PrivateKey:
		publicKey := key.Public()

		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to encode public key: %w", err)
		}

		publicKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  PEMTypeEd25519Public,
			Bytes: publicKeyBytes,
		})

		return &Ed25519Key{
			PrivateKey:    key,
			PublicKey:     publicKey.(ed25519.PublicKey), //nolint:forcetypeassert,errcheck
			PrivateKeyPEM: p.Key,
			PublicKeyPEM:  publicKeyPEM,
		}, nil
	case *mldsa.PrivateKey:
		return newMLDSAKeyFromPrivateKey(key, p.Key)
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
}

// GetEd25519Key parses PEM-encoded Ed25519 key.
func (p *PEMEncodedKey) GetEd25519Key() (*Ed25519Key, error) {
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Ed25519 key: %w", err)
	}

	ed25519Key, ok := key.(ed25519.PrivateKey)

	if !ok {
		return nil, fmt.Errorf("failed parsing Ed25519 key, got wrong key type")
	}

	publicKey := ed25519Key.Public()

	pubBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed encoding public key: %w", err)
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeEd25519Public,
		Bytes: pubBytes,
	})

	return &Ed25519Key{
		PrivateKey:    ed25519Key,
		PublicKey:     publicKey.(ed25519.PublicKey), //nolint:forcetypeassert,errcheck
		PrivateKeyPEM: p.Key,
		PublicKeyPEM:  pubPEM,
	}, nil
}

// GetMLDSAKey parses PEM-encoded ML-DSA key.
func (p *PEMEncodedKey) GetMLDSAKey() (*MLDSAKey, error) {
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ML-DSA key: %w", err)
	}

	mldsaKey, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("failed parsing ML-DSA key, got wrong key type")
	}

	return newMLDSAKeyFromPrivateKey(mldsaKey, p.Key)
}

// GetECDSAKey parses PEM-encoded ECDSA key.
func (p *PEMEncodedKey) GetECDSAKey() (*ECDSAKey, error) {
	block, _ := pem.Decode(p.Key)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	ecdsaKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ECDSA key: %w", err)
	}

	publicKey := ecdsaKey.Public()

	pubBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed encoding public key: %w", err)
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  PEMTypeECPublic,
		Bytes: pubBytes,
	})

	return &ECDSAKey{
		keyEC:        ecdsaKey,
		KeyPEM:       p.Key,
		PublicKeyPEM: pubPEM,
	}, nil
}

// DeepCopy implements DeepCopy interface.
func (p *PEMEncodedKey) DeepCopy() *PEMEncodedKey {
	if p == nil {
		return nil
	}

	out := new(PEMEncodedKey)
	p.DeepCopyInto(out)

	return out
}

// DeepCopyInto implements DeepCopy interface.
func (p *PEMEncodedKey) DeepCopyInto(out *PEMEncodedKey) {
	if p.Key != nil {
		out.Key = make([]byte, len(p.Key))
		copy(out.Key, p.Key)
	}
}
