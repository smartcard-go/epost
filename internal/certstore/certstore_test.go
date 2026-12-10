package certstore_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/epost/internal/certstore"
	"github.com/smartcard-go/smime"
)

func makeCert(t *testing.T, cn, email string, notAfter time.Time, ku x509.KeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: cn},
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       notAfter,
		KeyUsage:       ku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestStoreImportLookupRemove(t *testing.T) {
	st := certstore.New(t.TempDir())

	// 1. Import PEM certificate.
	bobSignOnly, _ := makeCert(t, "Bob Old", "bob@example.com", time.Now().Add(24*time.Hour), x509.KeyUsageDigitalSignature)
	bobEnc, _ := makeCert(t, "Bob Enc", "bob@example.com", time.Now().Add(48*time.Hour), x509.KeyUsageKeyAgreement)

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bobSignOnly.Raw})
	if _, err := st.ImportBytes(pemBytes); err != nil {
		t.Fatalf("Import PEM: %v", err)
	}
	// 2. Import DER .p7c bundle.
	p7c, err := cms.CertificatesOnly(bobEnc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportBytes(p7c); err != nil {
		t.Fatalf("Import p7c: %v", err)
	}

	// Lookup should prefer the encryption-capable certificate for bob@example.com.
	got, err := st.Lookup("BOB@EXAMPLE.COM", time.Now())
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got.Subject.CommonName != "Bob Enc" {
		t.Fatalf("Lookup returned %q, want Bob Enc", got.Subject.CommonName)
	}

	// 3. Import certificate extracted directly from a signed S/MIME .eml message.
	aliceCert, aliceKey := makeCert(t, "Alice", "alice@example.com", time.Now().Add(24*time.Hour), x509.KeyUsageDigitalSignature|x509.KeyUsageKeyAgreement)
	signed, err := smime.Sign([]byte("From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nHello\r\n"), aliceCert, aliceKey, smime.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportBytes(signed); err != nil {
		t.Fatalf("Import signed .eml: %v", err)
	}
	if _, err := st.Lookup("alice@example.com", time.Now()); err != nil {
		t.Fatalf("Lookup(alice): %v", err)
	}

	emails, err := st.Emails()
	if err != nil {
		t.Fatal(err)
	}
	if len(emails) != 2 {
		t.Fatalf("Emails() = %v, want 2 addresses", emails)
	}

	n, err := st.Remove("bob@example.com")
	if err != nil || n != 2 {
		t.Fatalf("Remove(bob) = (%d, %v), want (2, nil)", n, err)
	}
	if _, err := st.Lookup("bob@example.com", time.Now()); !errors.Is(err, certstore.ErrNotFound) {
		t.Fatalf("Lookup after Remove = %v, want ErrNotFound", err)
	}
}
