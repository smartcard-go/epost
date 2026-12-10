// Package certstore manages a local directory of S/MIME recipient X.509
// certificates indexed by email address.
package certstore

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/smime"
)

var (
	// ErrNotFound is returned when no stored certificate matches an email address.
	ErrNotFound = errors.New("certstore: certificate not found")

	oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
)

// Entry represents a stored recipient certificate.
type Entry struct {
	Email       string
	Fingerprint string
	Path        string
	Certificate *x509.Certificate
}

// Store is a directory-backed S/MIME recipient certificate store.
type Store struct {
	Dir string
}

// DefaultDir returns ~/.config/epost/certs (or $XDG_CONFIG_HOME/epost/certs).
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "epost", "certs"), nil
}

// New creates a Store at dir.
func New(dir string) *Store {
	return &Store{Dir: dir}
}

// ImportBytes extracts one or more X.509 certificates from PEM, DER, CMS
// (.p7c/.p7s), or a signed S/MIME (.eml) message and saves every certificate
// carrying an email address to the store.
func (s *Store) ImportBytes(raw []byte) ([]Entry, error) {
	certs, err := extractCertificates(raw)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("certstore: no certificates found in input")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("certstore: create %s: %w", s.Dir, err)
	}

	var imported []Entry
	for _, cert := range certs {
		if cert.IsCA {
			continue
		}
		emails := CertEmails(cert)
		if len(emails) == 0 {
			continue
		}
		fp := Fingerprint(cert)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		for _, email := range emails {
			name := filenameFor(email, fp)
			path := filepath.Join(s.Dir, name)
			if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
				return imported, fmt.Errorf("certstore: write %s: %w", path, err)
			}
			imported = append(imported, Entry{
				Email:       email,
				Fingerprint: fp,
				Path:        path,
				Certificate: cert,
			})
		}
	}
	if len(imported) == 0 {
		return nil, errors.New("certstore: no leaf certificates with an email address found")
	}
	return imported, nil
}

// ImportFile reads path and imports all email-bearing leaf certificates.
func (s *Store) ImportFile(path string) ([]Entry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return s.ImportBytes(raw)
}

// List returns all certificates stored in s.Dir sorted by email and NotAfter
// (newest first). Missing directories return an empty slice without error.
func (s *Store) List() ([]Entry, error) {
	dirEntries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var entries []Entry
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".pem") {
			continue
		}
		fullPath := filepath.Join(s.Dir, de.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		email := emailFromFilename(de.Name())
		if email == "" {
			if emails := CertEmails(cert); len(emails) > 0 {
				email = emails[0]
			}
		}
		entries = append(entries, Entry{
			Email:       email,
			Fingerprint: Fingerprint(cert),
			Path:        fullPath,
			Certificate: cert,
		})
	}

	slices.SortFunc(entries, func(a, b Entry) int {
		if c := strings.Compare(a.Email, b.Email); c != 0 {
			return c
		}
		return b.Certificate.NotAfter.Compare(a.Certificate.NotAfter)
	})
	return entries, nil
}

// Lookup returns the best stored certificate for email (preferring currently
// valid certificates with KeyEncipherment/KeyAgreement and the latest NotAfter).
func (s *Store) Lookup(email string, now time.Time) (*x509.Certificate, error) {
	want := strings.ToLower(strings.TrimSpace(email))
	if want == "" {
		return nil, ErrNotFound
	}
	if now.IsZero() {
		now = time.Now()
	}
	entries, err := s.List()
	if err != nil {
		return nil, err
	}

	var candidates []*x509.Certificate
	for _, e := range entries {
		if e.Email == want || slices.Contains(CertEmails(e.Certificate), want) {
			candidates = append(candidates, e.Certificate)
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, want)
	}

	// Score candidates: valid now > supports encryption KeyUsage > latest NotAfter.
	slices.SortFunc(candidates, func(a, b *x509.Certificate) int {
		aValid := !now.Before(a.NotBefore) && !now.After(a.NotAfter)
		bValid := !now.Before(b.NotBefore) && !now.After(b.NotAfter)
		if aValid != bValid {
			if aValid {
				return -1
			}
			return 1
		}
		aEnc := canEncrypt(a)
		bEnc := canEncrypt(b)
		if aEnc != bEnc {
			if aEnc {
				return -1
			}
			return 1
		}
		return b.NotAfter.Compare(a.NotAfter)
	})
	return candidates[0], nil
}

// Remove deletes all stored certificates matching email and returns the number
// of files removed.
func (s *Store) Remove(email string) (int, error) {
	want := strings.ToLower(strings.TrimSpace(email))
	entries, err := s.List()
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		if e.Email == want {
			if err := os.Remove(e.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return removed, err
			}
			removed++
		}
	}
	if removed == 0 {
		return 0, fmt.Errorf("%w: %s", ErrNotFound, want)
	}
	return removed, nil
}

// Emails returns the unique, sorted email addresses currently in the store.
func (s *Store) Emails() ([]string, error) {
	entries, err := s.List()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(entries))
	var out []string
	for _, e := range entries {
		if e.Email == "" {
			continue
		}
		if _, ok := seen[e.Email]; !ok {
			seen[e.Email] = struct{}{}
			out = append(out, e.Email)
		}
	}
	return out, nil
}

// CertEmails extracts all normalized lowercase email addresses from cert's
// SAN rfc822Name entries (falling back to Subject emailAddress if absent).
func CertEmails(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "" {
			return
		}
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			out = append(out, low)
		}
	}
	for _, e := range cert.EmailAddresses {
		add(e)
	}
	if len(out) == 0 {
		for _, attr := range cert.Subject.Names {
			if attr.Type.Equal(oidEmailAddress) {
				if s, ok := attr.Value.(string); ok {
					add(s)
				}
			}
		}
	}
	return out
}

// Fingerprint returns the lowercase hex SHA-256 fingerprint of cert.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func canEncrypt(cert *x509.Certificate) bool {
	if cert.KeyUsage == 0 {
		return true
	}
	return cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) != 0
}

func filenameFor(email, fp string) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '@' || r == '.' || r == '-' || r == '_' || r == '+' {
			return r
		}
		return '_'
	}, strings.ToLower(email))
	shortFP := fp
	if len(shortFP) > 12 {
		shortFP = shortFP[:12]
	}
	return safe + "--" + shortFP + ".pem"
}

func emailFromFilename(name string) string {
	base := strings.TrimSuffix(name, ".pem")
	email, _, ok := strings.Cut(base, "--")
	if !ok {
		return ""
	}
	return strings.ToLower(email)
}

func extractCertificates(raw []byte) ([]*x509.Certificate, error) {
	// 1. Try PEM certificate blocks.
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certstore: parse PEM certificate: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	if len(certs) > 0 {
		return certs, nil
	}

	// 2. Try single DER X.509 certificate.
	if cert, err := x509.ParseCertificate(raw); err == nil {
		return []*x509.Certificate{cert}, nil
	}

	// 3. Try DER CMS SignedData / CertificatesOnly (.p7c / .p7s).
	if sd, err := cms.Parse(raw); err == nil && len(sd.Certificates) > 0 {
		return sd.Certificates, nil
	}

	// 4. Try S/MIME signed email message (.eml).
	if info, err := smime.Inspect(raw); err == nil && len(info.Certificates) > 0 {
		return info.Certificates, nil
	}

	return nil, errors.New("certstore: input is not a PEM/DER certificate, CMS bundle, or signed S/MIME message")
}
