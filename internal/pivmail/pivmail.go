// Package pivmail bridges generic SP 800-73-5 PIV smart cards (smartcard-go/piv)
// with S/MIME signing, multi-slot decryption, and SMTP mutual TLS.
package pivmail

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/smime"
)

// ecdhAdapter adapts *piv.Key to cms.KeyAgreement without exporting private key material.
type ecdhAdapter struct {
	ctx context.Context
	key *piv.Key
}

func (a ecdhAdapter) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return a.key.ECDH(a.ctx, remote)
}

// KeyAgreement wraps a PIV key for RFC 5753 ECDH CMS decryption.
func KeyAgreement(ctx context.Context, key *piv.Key) cms.KeyAgreement {
	return ecdhAdapter{ctx: ctx, key: key}
}

// DecryptMatch records which PIV slot matched an encrypted message's RecipientInfo.
type DecryptMatch struct {
	Slot        piv.Slot
	Certificate *x509.Certificate
}

// DecryptLookup returns an [smime.RecipientLookup] that scans the card's
// Key Management slot (9D) followed by all 20 Retired Key Management slots
// (82..95) — or only explicitSlot when non-zero — and returns the matching
// RSA [crypto.Decrypter] or ECDH [cms.KeyAgreement] key.
//
// When a match is found, *matched (if non-nil) is populated with the matched
// slot and certificate.
func DecryptLookup(ctx context.Context, card *piv.Card, explicitSlot piv.Slot, matched *DecryptMatch) smime.RecipientLookup {
	return func(recipients []*cms.RecipientInfo) (*cms.RecipientInfo, any, error) {
		slots := decryptionSlots(explicitSlot)
		for _, slot := range slots {
			cert, err := card.Certificate(ctx, slot)
			if err != nil {
				if errors.Is(err, piv.ErrNotFound) {
					continue
				}
				return nil, nil, fmt.Errorf("piv: read certificate in slot %s: %w", slot, err)
			}
			for _, r := range recipients {
				if !r.MatchesCertificate(cert) {
					continue
				}
				key, err := card.KeyFor(slot, cert.PublicKey)
				if err != nil {
					return nil, nil, fmt.Errorf("piv: prepare key in slot %s: %w", slot, err)
				}
				if matched != nil {
					*matched = DecryptMatch{Slot: slot, Certificate: cert}
				}
				switch cert.PublicKey.(type) {
				case *rsa.PublicKey:
					return r, key.Decrypter(ctx), nil
				case *ecdsa.PublicKey, *ecdh.PublicKey:
					return r, KeyAgreement(ctx, key), nil
				default:
					return nil, nil, fmt.Errorf("piv: unsupported decryption key type %T in slot %s", cert.PublicKey, slot)
				}
			}
		}
		return nil, nil, nil
	}
}

func decryptionSlots(explicitSlot piv.Slot) []piv.Slot {
	if explicitSlot != 0 {
		return []piv.Slot{explicitSlot}
	}
	slots := make([]piv.Slot, 0, 21)
	slots = append(slots, piv.SlotKeyManagement)
	for i := 1; i <= 20; i++ {
		if s, ok := piv.RetiredSlot(i); ok {
			slots = append(slots, s)
		}
	}
	return slots
}

// SigningKey loads the certificate and private key handle for slot (defaulting
// to piv.SlotSignature, 9C).
func SigningKey(ctx context.Context, card *piv.Card, slot piv.Slot) (*x509.Certificate, *piv.Key, error) {
	if slot == 0 {
		slot = piv.SlotSignature
	}
	cert, err := card.Certificate(ctx, slot)
	if err != nil {
		return nil, nil, fmt.Errorf("piv: read signing certificate in slot %s: %w", slot, err)
	}
	key, err := card.KeyFor(slot, cert.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("piv: prepare signing key in slot %s: %w", slot, err)
	}
	return cert, key, nil
}

// TLSClientCertificate loads the certificate and private key from slot
// (defaulting to piv.SlotAuthentication, 9A) as a [tls.Certificate] suitable
// for SMTP mutual TLS authentication.
func TLSClientCertificate(ctx context.Context, card *piv.Card, slot piv.Slot) (tls.Certificate, error) {
	if slot == 0 {
		slot = piv.SlotAuthentication
	}
	cert, err := card.Certificate(ctx, slot)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("piv: read mTLS certificate in slot %s: %w", slot, err)
	}
	key, err := card.KeyFor(slot, cert.PublicKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("piv: prepare mTLS key in slot %s: %w", slot, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  key.Signer(ctx),
		Leaf:        cert,
	}, nil
}
