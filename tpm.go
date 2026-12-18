package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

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

// keyTemplate is a non-exportable ECDSA P-256 signing key: fixedTPM and
// fixedParent forbid duplication, sensitiveDataOrigin means the TPM generated
// the private key itself.
var keyTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		SignEncrypt:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
		Scheme: tpm2.TPMTECCScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA,
				&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
		KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
	}),
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
}

// OpenTPM opens the TPM device and (re)creates the SRK. The SRK is derived
// deterministically from the owner seed with the standard TCG template, so
// it is the same key on every start.
func OpenTPM(path string) (*TPM, error) {
	dev, err := linuxtpm.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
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
// dictionary-attack protection rate-limits guessing.
func (t *TPM) CreateKey(pin []byte) (pub, priv []byte, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: t.srk.Handle, Name: t.srk.Name, Auth: t.session(nil, true)},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: pin},
		}},
		InPublic: tpm2.New2B(keyTemplate),
	}.Execute(t.dev)
	if err != nil {
		return nil, nil, fmt.Errorf("create key: %w", err)
	}
	return tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate), nil
}

// Sign loads the wrapped key, signs a SHA-256 digest and returns an ASN.1
// DER ECDSA signature (the crypto.Signer format).
func (t *TPM) Sign(pub, priv, pin, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("digest must be SHA-256")
	}
	inPub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub)
	if err != nil {
		return nil, fmt.Errorf("parse public area: %w", err)
	}
	inPriv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](priv)
	if err != nil {
		return nil, fmt.Errorf("parse private area: %w", err)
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
		KeyHandle: tpm2.AuthHandle{Handle: key.ObjectHandle, Name: key.Name, Auth: auth},
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
		},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(t.dev)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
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

// PublicKey decodes a marshalled public area created from keyTemplate.
func PublicKey(pub []byte) (*ecdsa.PublicKey, error) {
	b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pub)
	if err != nil {
		return nil, err
	}
	p, err := b.Contents()
	if err != nil {
		return nil, err
	}
	if p.Type != tpm2.TPMAlgECC {
		return nil, errors.New("not an ECC key")
	}
	params, err := p.Parameters.ECCDetail()
	if err != nil {
		return nil, err
	}
	if params.CurveID != tpm2.TPMECCNistP256 {
		return nil, errors.New("not a P-256 key")
	}
	pt, err := p.Unique.ECC()
	if err != nil {
		return nil, err
	}
	if len(pt.X.Buffer) > 32 || len(pt.Y.Buffer) > 32 {
		return nil, errors.New("malformed point")
	}
	raw := make([]byte, 65)
	raw[0] = 4
	copy(raw[33-len(pt.X.Buffer):33], pt.X.Buffer)
	copy(raw[65-len(pt.Y.Buffer):], pt.Y.Buffer)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
}
