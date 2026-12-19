package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Algorithm is a key type the TPM can generate.
type Algorithm string

const (
	ECDSAP256 Algorithm = "ecdsa-p256"
	ECDSAP384 Algorithm = "ecdsa-p384"
	ECDSAP521 Algorithm = "ecdsa-p521"
	RSA2048   Algorithm = "rsa-2048"
	RSA3072   Algorithm = "rsa-3072"
)

// Algorithms lists the supported key types, preferred first; create picks
// the first one the TPM supports. P-384 leads: NSA's December 2026 advisory
// and the browser root programs are retiring 256-bit ECC.
var Algorithms = []Algorithm{ECDSAP384, ECDSAP521, RSA3072, ECDSAP256, RSA2048}

// Legacy reports key types kept for servers and TPMs that lack the others:
// 256-bit ECC (being retired, see above) and RSA 2048 (112-bit security,
// disallowed by NIST after 2030).
func (a Algorithm) Legacy() bool { return a == ECDSAP256 || a == RSA2048 }

var curves = map[Algorithm]tpm2.TPMECCCurve{
	ECDSAP256: tpm2.TPMECCNistP256,
	ECDSAP384: tpm2.TPMECCNistP384,
	ECDSAP521: tpm2.TPMECCNistP521,
}

var rsaBits = map[Algorithm]tpm2.TPMIRSAKeyBits{RSA2048: 2048, RSA3072: 3072}

// attrs make a key non-exportable: fixedTPM and fixedParent forbid
// duplication, sensitiveDataOrigin means the TPM generated the private key.
// Sign-only: the key can never decrypt.
var attrs = tpm2.TPMAObject{
	FixedTPM:            true,
	FixedParent:         true,
	SensitiveDataOrigin: true,
	UserWithAuth:        true,
	SignEncrypt:         true,
}

// template returns the public template for a. The signing scheme is left
// NULL so each Sign call names its hash (RSA keys sign SHA-256 and SHA-512).
func (a Algorithm) template() (tpm2.TPMTPublic, error) {
	if curve, ok := curves[a]; ok {
		return tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgECC,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme:    tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgNull},
				CurveID:   curve,
				KDF:       tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
		}, nil
	}
	if bits, ok := rsaBits[a]; ok {
		return tpm2.TPMTPublic{
			Type:             tpm2.TPMAlgRSA,
			NameAlg:          tpm2.TPMAlgSHA256,
			ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme:    tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
				KeyBits:   bits,
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{}),
		}, nil
	}
	return tpm2.TPMTPublic{}, fmt.Errorf("unknown algorithm %q", a)
}

// TPM is a connection to the TPM with the storage root key (SRK) loaded.
// Every key is wrapped by the SRK: its private half never leaves the TPM in
// the clear, and the wrapped blob only loads on the TPM that created it.
// Methods serialize access; the TPM processes one command at a time anyway.
type TPM struct {
	mu     sync.Mutex
	dev    transport.TPMCloser
	srk    tpm2.NamedHandle
	srkPub tpm2.TPMTPublic
}

// OpenTPM opens the TPM character device.
func OpenTPM(path string) (*TPM, error) {
	dev, err := linuxtpm.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return NewTPM(dev)
}

// NewTPM takes ownership of dev and (re)creates the SRK. The SRK derives
// deterministically from the owner seed with the standard TCG template, so
// it is the same key on every start.
func NewTPM(dev transport.TPMCloser) (*TPM, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(dev)
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("create storage root key: %w", err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		dev.Close()
		return nil, err
	}
	return &TPM{
		dev:    dev,
		srk:    tpm2.NamedHandle{Handle: rsp.ObjectHandle, Name: rsp.Name},
		srkPub: *pub,
	}, nil
}

func (t *TPM) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	tpm2.FlushContext{FlushHandle: t.srk.Handle}.Execute(t.dev)
	return t.dev.Close()
}

// Supported reports whether the TPM can create keys of type a.
func (t *TPM) Supported(a Algorithm) bool {
	tmpl, err := a.template()
	if err != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err = tpm2.TestParms{Parameters: tpm2.TPMTPublicParms{Type: tmpl.Type, Parameters: tmpl.Parameters}}.Execute(t.dev)
	return err == nil
}

// Preferred is the first of Algorithms the TPM supports, or "" if none.
func (t *TPM) Preferred() Algorithm {
	for _, a := range Algorithms {
		if t.Supported(a) {
			return a
		}
	}
	return ""
}

// session returns an HMAC session salted with the SRK, so authorization
// values cross the bus neither in the clear nor brute-forceable from a
// recorded HMAC. encryptIn additionally encrypts the first command parameter.
func (t *TPM) session(auth []byte, encryptIn bool) tpm2.Session {
	opts := []tpm2.AuthOption{tpm2.Auth(auth), tpm2.Salted(t.srk.Handle, t.srkPub)}
	if encryptIn {
		opts = append(opts, tpm2.AESEncryption(128, tpm2.EncryptIn))
	}
	return tpm2.HMAC(tpm2.TPMAlgSHA256, 16, opts...)
}

// CreateKey generates a new key inside the TPM and returns its public area
// and SRK-wrapped private area, both TPM-marshalled. A non-empty pin becomes
// the key's authValue: the TPM refuses to sign without it and its
// dictionary-attack protection rate-limits guessing. The PIN travels to the
// TPM encrypted.
func (t *TPM) CreateKey(a Algorithm, pin []byte) (pub, priv []byte, err error) {
	tmpl, err := a.template()
	if err != nil {
		return nil, nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: t.srk.Handle, Name: t.srk.Name, Auth: t.session(nil, true)},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: pin},
		}},
		InPublic: tpm2.New2B(tmpl),
	}.Execute(t.dev)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s key: %w", a, err)
	}
	return tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate), nil
}

var tpmHash = map[crypto.Hash]tpm2.TPMIAlgHash{
	crypto.SHA256: tpm2.TPMAlgSHA256,
	crypto.SHA384: tpm2.TPMAlgSHA384,
	crypto.SHA512: tpm2.TPMAlgSHA512,
}

// Sign loads the wrapped key and signs digest, which was computed with h. It
// returns the crypto.Signer encoding: ASN.1 DER for ECDSA, PKCS #1 v1.5 for
// RSA.
func (t *TPM) Sign(pub, priv, pin, digest []byte, h crypto.Hash) ([]byte, error) {
	alg, ok := tpmHash[h]
	if !ok || len(digest) != h.Size() {
		return nil, fmt.Errorf("unsupported digest %v", h)
	}
	inPub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub)
	if err != nil {
		return nil, fmt.Errorf("parse public area: %w", err)
	}
	contents, err := inPub.Contents()
	if err != nil {
		return nil, err
	}
	inPriv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](priv)
	if err != nil {
		return nil, fmt.Errorf("parse private area: %w", err)
	}
	scheme := tpm2.TPMTSigScheme{
		Scheme:  tpm2.TPMAlgECDSA,
		Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: alg}),
	}
	if contents.Type == tpm2.TPMAlgRSA {
		scheme = tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgRSASSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSchemeHash{HashAlg: alg}),
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	key, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: t.srk.Handle, Name: t.srk.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    *inPriv,
		InPublic:     *inPub,
	}.Execute(t.dev)
	if err != nil {
		return nil, fmt.Errorf("load key (created on another TPM, or TPM was cleared?): %w", err)
	}
	defer tpm2.FlushContext{FlushHandle: key.ObjectHandle}.Execute(t.dev)

	// An empty authValue has nothing to protect; skip the salted session's
	// extra ECDH round trip.
	auth := tpm2.PasswordAuth(nil)
	if len(pin) > 0 {
		auth = t.session(pin, false)
	}
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: key.ObjectHandle, Name: key.Name, Auth: auth},
		Digest:     tpm2.TPM2BDigest{Buffer: digest},
		InScheme:   scheme,
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(t.dev)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if contents.Type == tpm2.TPMAlgRSA {
		sig, err := rsp.Signature.Signature.RSASSA()
		if err != nil {
			return nil, err
		}
		return sig.Sig.Buffer, nil
	}
	sig, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig.SignatureR.Buffer),
		new(big.Int).SetBytes(sig.SignatureS.Buffer),
	})
}

// PublicKey decodes a marshalled public area created from a template above.
func PublicKey(pub []byte) (crypto.PublicKey, error) {
	b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub)
	if err != nil {
		return nil, err
	}
	p, err := b.Contents()
	if err != nil {
		return nil, err
	}
	switch p.Type {
	case tpm2.TPMAlgECC:
		params, err := p.Parameters.ECCDetail()
		if err != nil {
			return nil, err
		}
		var curve elliptic.Curve
		switch params.CurveID {
		case tpm2.TPMECCNistP256:
			curve = elliptic.P256()
		case tpm2.TPMECCNistP384:
			curve = elliptic.P384()
		case tpm2.TPMECCNistP521:
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %v", params.CurveID)
		}
		pt, err := p.Unique.ECC()
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(pt.X.Buffer) > size || len(pt.Y.Buffer) > size {
			return nil, errors.New("malformed point")
		}
		raw := make([]byte, 1+2*size)
		raw[0] = 4
		copy(raw[1+size-len(pt.X.Buffer):1+size], pt.X.Buffer)
		copy(raw[1+2*size-len(pt.Y.Buffer):], pt.Y.Buffer)
		return ecdsa.ParseUncompressedPublicKey(curve, raw)
	case tpm2.TPMAlgRSA:
		params, err := p.Parameters.RSADetail()
		if err != nil {
			return nil, err
		}
		n, err := p.Unique.RSA()
		if err != nil {
			return nil, err
		}
		e := int(params.Exponent)
		if e == 0 {
			e = 65537
		}
		if len(n.Buffer)*8 != int(params.KeyBits) {
			return nil, errors.New("malformed RSA modulus")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n.Buffer), E: e}, nil
	}
	return nil, fmt.Errorf("unsupported key type %v", p.Type)
}
