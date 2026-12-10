package cli

import (
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/epost/internal/certstore"
	"github.com/smartcard-go/epost/internal/pivmail"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/smime"
	"github.com/spf13/cobra"
)

func (a *App) signCmd() *cobra.Command {
	var (
		slotName       string
		hashName       string
		opaque         bool
		protectHeaders bool
		outPath        string
	)
	cmd := &cobra.Command{
		Use:   "sign [FILE]",
		Short: "S/MIME sign an RFC 5322 message file or stdin using a PIV card",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			msg, err := readMessageInput(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			hashAlg, err := parseHash(hashName)
			if err != nil {
				return err
			}
			slot, err := parseSlot(slotName)
			if err != nil {
				return err
			}

			var signed []byte
			ctx := cmd.Context()
			err = a.withCard(ctx, func(_ pcsc.Reader, card *piv.Card) error {
				cert, key, err := pivmail.SigningKey(ctx, card, slot)
				if err != nil {
					return err
				}
				signed, err = smime.Sign(msg, cert, key.Signer(ctx), smime.SignOptions{
					Hash:           hashAlg,
					Opaque:         opaque,
					ProtectHeaders: protectHeaders,
				})
				return err
			})
			if err != nil {
				return err
			}
			return termio.Output(a.Out, outPath, signed)
		},
	}
	f := cmd.Flags()
	f.StringVar(&slotName, "slot", "9c", "PIV signing slot (default 9c)")
	f.StringVar(&hashName, "hash", "sha256", "signing digest: sha256, sha384, sha512")
	f.BoolVar(&opaque, "opaque", false, "emit opaque application/pkcs7-mime instead of multipart/signed")
	f.BoolVar(&protectHeaders, "protect-headers", false, "protect email headers per RFC 9788 (message/rfc822)")
	f.StringVarP(&outPath, "out", "o", "", "write signed message to file (default stdout)")
	return cmd
}

func (a *App) encryptCmd() *cobra.Command {
	var (
		recipients         []string
		recipientCertFiles []string
		encryptToSelf      bool
		cipherName         string
		pkcs1v15           bool
		protectHeaders     bool
		outPath            string
	)
	cmd := &cobra.Command{
		Use:   "encrypt [FILE]",
		Short: "S/MIME encrypt an RFC 5322 message file or stdin for one or more recipients",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			msg, err := readMessageInput(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			cipherAlg, err := parseCipher(cipherName)
			if err != nil {
				return err
			}

			var certs []*x509.Certificate
			for _, p := range recipientCertFiles {
				c, err := pki.ReadCertificate(p)
				if err != nil {
					return fmt.Errorf("recipient cert %s: %w", p, err)
				}
				certs = appendUniqueCert(certs, c)
			}

			if len(recipients) > 0 {
				st, err := a.store()
				if err != nil {
					return err
				}
				now := time.Now()
				for _, email := range recipients {
					c, err := st.Lookup(email, now)
					if err != nil {
						return fmt.Errorf("lookup recipient cert for %s: %w", email, err)
					}
					certs = appendUniqueCert(certs, c)
				}
			}

			if encryptToSelf {
				ctx := cmd.Context()
				if err := a.withCard(ctx, func(_ pcsc.Reader, card *piv.Card) error {
					c, err := card.Certificate(ctx, piv.SlotKeyManagement)
					if err != nil {
						return fmt.Errorf("piv: read slot 9D certificate for --encrypt-to-self: %w", err)
					}
					certs = appendUniqueCert(certs, c)
					return nil
				}); err != nil {
					return err
				}
			}

			if len(certs) == 0 {
				return clierr.Usage("specify at least one recipient via --to, --recipient-cert, or --encrypt-to-self")
			}

			encrypted, err := smime.Encrypt(msg, certs, smime.EncryptOptions{
				Cipher:         cipherAlg,
				UsePKCS1v15:    pkcs1v15,
				ProtectHeaders: protectHeaders,
			})
			if err != nil {
				return err
			}
			return termio.Output(a.Out, outPath, encrypted)
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&recipients, "to", nil, "recipient email(s) to look up in the certificate store")
	f.StringSliceVar(&recipientCertFiles, "recipient-cert", nil, "explicit recipient X.509 certificate file(s)")
	f.BoolVar(&encryptToSelf, "encrypt-to-self", false, "also encrypt to the PIV card's key management slot (9D)")
	f.StringVar(&cipherName, "cipher", "aes256-cbc", "encryption cipher: aes256-cbc, aes128-cbc, aes256-gcm, aes128-gcm")
	f.BoolVar(&pkcs1v15, "pkcs1v15", false, "use legacy RSA PKCS#1 v1.5 key transport instead of RSA-OAEP SHA-256")
	f.BoolVar(&protectHeaders, "protect-headers", false, "protect email headers per RFC 9788 (message/rfc822)")
	f.StringVarP(&outPath, "out", "o", "", "write encrypted message to file (default stdout)")
	return cmd
}

// VerifyResultJSON is emitted by `epost verify --json`.
type VerifyResultJSON struct {
	Verified         bool       `json:"verified"`
	Opaque           bool       `json:"opaque"`
	ProtectedHeaders bool       `json:"protected_headers"`
	SigningTime      *time.Time `json:"signing_time,omitempty"`
	Signers          []CertJSON `json:"signers"`
	Revocation       string     `json:"revocation,omitempty"`
}

// CertJSON summarizes an X.509 certificate in JSON output.
type CertJSON struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	Emails      []string  `json:"emails,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
}

func certToJSON(c *x509.Certificate) CertJSON {
	return CertJSON{
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		Serial:      fmt.Sprintf("0x%x", c.SerialNumber),
		Emails:      certstore.CertEmails(c),
		NotBefore:   c.NotBefore.UTC(),
		NotAfter:    c.NotAfter.UTC(),
		PublicKey:   sheet.PublicKeyName(c.PublicKey),
		Fingerprint: certstore.Fingerprint(c),
	}
}

func (a *App) verifyCmd() *cobra.Command {
	var (
		rootsPath         string
		intermediatesPath string
		crlPaths          []string
		fetchCRLs         bool
		useOCSP           bool
		noVerifyTrust     bool
		noVerifySender    bool
		outPath           string
	)
	cmd := &cobra.Command{
		Use:   "verify [FILE]",
		Short: "verify an S/MIME signed message, certificate chain, and sender binding",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			msg, err := readMessageInput(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}

			verifyOpts := smime.VerifyOptions{
				SkipTrustVerify: noVerifyTrust,
				SkipSenderCheck: noVerifySender,
			}
			if !noVerifyTrust && (rootsPath != "" || intermediatesPath != "") {
				xOpts, err := pki.VerifyOptions(rootsPath, intermediatesPath)
				if err != nil {
					return err
				}
				verifyOpts.Roots = xOpts.Roots
				verifyOpts.Intermediates = xOpts.Intermediates
			}

			vm, err := smime.Verify(msg, verifyOpts)
			if err != nil {
				return err
			}

			var revStatus string
			if !noVerifyTrust && (len(crlPaths) > 0 || fetchCRLs || useOCSP) {
				revOpts := pki.RevocationOptions{
					CRLFiles:  crlPaths,
					FetchCRLs: fetchCRLs,
					OCSP:      useOCSP,
				}
				for _, chains := range vm.Chains {
					res, err := pki.CheckRevocation(cmd.Context(), chains, revOpts)
					if err != nil {
						return fmt.Errorf("%w: revocation check: %w", smime.ErrVerification, err)
					}
					revStatus = fmt.Sprintf("ok (checked %d cert(s), %d CRL(s), %d OCSP)", res.Checked, res.CRLs, res.OCSP)
				}
			}

			if outPath != "" {
				if err := termio.Output(a.Out, outPath, vm.Message); err != nil {
					return err
				}
			}

			out := VerifyResultJSON{
				Verified:         true,
				Opaque:           vm.Opaque,
				ProtectedHeaders: vm.ProtectedHeaders,
				Signers:          make([]CertJSON, len(vm.Signers)),
				Revocation:       revStatus,
			}
			if !vm.SigningTime.IsZero() {
				t := vm.SigningTime.UTC()
				out.SigningTime = &t
			}
			for i, c := range vm.Signers {
				out.Signers[i] = certToJSON(c)
			}

			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				status := "valid"
				if noVerifyTrust {
					status = "valid (trust chain not checked)"
				}
				s.Row("Signature", status)
				if out.Opaque {
					s.Row("Format", "application/pkcs7-mime (opaque)")
				} else {
					s.Row("Format", "multipart/signed (detached)")
				}
				if out.ProtectedHeaders {
					s.Row("Headers", "protected (RFC 9788)")
				}
				if out.SigningTime != nil {
					s.Row("Signing time", out.SigningTime.Format(time.RFC3339))
				}
				if out.Revocation != "" {
					s.Row("Revocation", out.Revocation)
				}
				for _, signer := range out.Signers {
					s.Row("Signer", signer.Subject)
					if len(signer.Emails) > 0 {
						s.Row("Email", strings.Join(signer.Emails, ", "))
					}
					s.Row("Issuer", signer.Issuer)
					s.Row("Key", signer.PublicKey)
					s.Row("Expires", sheet.Expiry(signer.NotAfter, time.Now()))
					if a.Verbose {
						s.Row("SHA-256", signer.Fingerprint)
					}
				}
				return s.Flush()
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&rootsPath, "roots", "", "PEM root CA bundle (default: system roots)")
	f.StringVar(&intermediatesPath, "intermediates", "", "PEM intermediate CA bundle")
	f.StringSliceVar(&crlPaths, "crl", nil, "local CRL file(s) for revocation checking")
	f.BoolVar(&fetchCRLs, "fetch-crls", false, "fetch CRL distribution points over HTTP")
	f.BoolVar(&useOCSP, "ocsp", false, "query OCSP responders for revocation status")
	f.BoolVar(&noVerifyTrust, "no-verify-trust", false, "skip X.509 CA chain verification (verify cryptographic signature only)")
	f.BoolVar(&noVerifySender, "no-verify-sender", false, "skip RFC 8551 From-header to certificate email check")
	f.StringVarP(&outPath, "out", "o", "", "write the verified message to file")
	return cmd
}

func (a *App) decryptCmd() *cobra.Command {
	var (
		slotName          string
		doVerify          bool
		rootsPath         string
		intermediatesPath string
		noVerifyTrust     bool
		noVerifySender    bool
		outPath           string
	)
	cmd := &cobra.Command{
		Use:   "decrypt [FILE]",
		Short: "decrypt an S/MIME encrypted message using PIV slot 9D or retired slots 82-95",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			msg, err := readMessageInput(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			slot, err := parseSlot(slotName)
			if err != nil {
				return err
			}

			var dec *smime.DecryptedMessage
			var matched pivmail.DecryptMatch
			ctx := cmd.Context()
			err = a.withCard(ctx, func(_ pcsc.Reader, card *piv.Card) error {
				lookup := pivmail.DecryptLookup(ctx, card, slot, &matched)
				dec, err = smime.Decrypt(msg, lookup)
				return err
			})
			if err != nil {
				return err
			}

			finalMsg := dec.Message
			if doVerify {
				verifyOpts := smime.VerifyOptions{
					SkipTrustVerify: noVerifyTrust,
					SkipSenderCheck: noVerifySender,
				}
				if !noVerifyTrust && (rootsPath != "" || intermediatesPath != "") {
					xOpts, err := pki.VerifyOptions(rootsPath, intermediatesPath)
					if err != nil {
						return err
					}
					verifyOpts.Roots = xOpts.Roots
					verifyOpts.Intermediates = xOpts.Intermediates
				}
				info, inspectErr := smime.Inspect(dec.Message)
				if inspectErr == nil && (info.Kind == smime.KindSignedDetached || info.Kind == smime.KindSignedOpaque) {
					vm, err := smime.Verify(dec.Message, verifyOpts)
					if err != nil {
						return err
					}
					finalMsg = vm.Message
					if a.Verbose && a.Err != nil && len(vm.Signers) > 0 {
						_, _ = fmt.Fprintf(a.Err, "verified signature from %s\n", vm.Signers[0].Subject)
					}
				}
			}

			if a.Verbose && a.Err != nil {
				_, _ = fmt.Fprintf(a.Err, "decrypted with PIV slot %s (%s)\n", matched.Slot, dec.Cipher)
			}
			return termio.Output(a.Out, outPath, finalMsg)
		},
	}
	f := cmd.Flags()
	f.StringVar(&slotName, "slot", "", "specific PIV slot to use (default: auto-match 9D and retired 82-95)")
	f.BoolVar(&doVerify, "verify", false, "also verify the inner S/MIME signature if present")
	f.StringVar(&rootsPath, "roots", "", "PEM root CA bundle for --verify")
	f.StringVar(&intermediatesPath, "intermediates", "", "PEM intermediate CA bundle for --verify")
	f.BoolVar(&noVerifyTrust, "no-verify-trust", false, "skip X.509 CA chain verification with --verify")
	f.BoolVar(&noVerifySender, "no-verify-sender", false, "skip From-header email check with --verify")
	f.StringVarP(&outPath, "out", "o", "", "write decrypted message to file (default stdout)")
	return cmd
}

// InspectResultJSON is emitted by `epost inspect --json`.
type InspectResultJSON struct {
	Kind         string          `json:"kind"`
	From         string          `json:"from,omitempty"`
	To           string          `json:"to,omitempty"`
	Cc           string          `json:"cc,omitempty"`
	Subject      string          `json:"subject,omitempty"`
	Date         string          `json:"date,omitempty"`
	MessageID    string          `json:"message_id,omitempty"`
	ContentType  string          `json:"content_type,omitempty"`
	SMIMEType    string          `json:"smime_type,omitempty"`
	MICAlg       string          `json:"micalg,omitempty"`
	Cipher       string          `json:"cipher,omitempty"`
	SigningTime  *time.Time      `json:"signing_time,omitempty"`
	Certificates []CertJSON      `json:"certificates,omitempty"`
	Recipients   []RecipientJSON `json:"recipients,omitempty"`
}

// RecipientJSON describes a CMS RecipientInfo in JSON output.
type RecipientJSON struct {
	Type         string `json:"type"`
	Serial       string `json:"serial,omitempty"`
	SubjectKeyID string `json:"subject_key_id,omitempty"`
	Algorithm    string `json:"algorithm"`
}

func (a *App) inspectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inspect [FILE]",
		Short: "inspect headers, S/MIME structure, certificates, and recipients of a message",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			msg, err := readMessageInput(a.In, cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			info, err := smime.Inspect(msg)
			if err != nil {
				return err
			}
			out := InspectResultJSON{
				Kind:        string(info.Kind),
				From:        info.From,
				To:          info.To,
				Cc:          info.Cc,
				Subject:     info.Subject,
				Date:        info.Date,
				MessageID:   info.MessageID,
				ContentType: info.ContentType,
				SMIMEType:   info.SMIMEType,
				MICAlg:      info.MICAlg,
			}
			if info.HasCipher {
				out.Cipher = info.Cipher.String()
			}
			if !info.SigningTime.IsZero() {
				t := info.SigningTime.UTC()
				out.SigningTime = &t
			}
			for _, c := range info.Certificates {
				out.Certificates = append(out.Certificates, certToJSON(c))
			}
			for _, r := range info.Recipients {
				rj := RecipientJSON{
					Type:      r.Type.String(),
					Algorithm: sheet.OIDName(r.KeyEncryptionAlgorithm.Algorithm),
				}
				if r.SerialNumber != nil {
					rj.Serial = fmt.Sprintf("0x%x", r.SerialNumber)
				}
				if len(r.SubjectKeyID) > 0 {
					rj.SubjectKeyID = hex.EncodeToString(r.SubjectKeyID)
				}
				out.Recipients = append(out.Recipients, rj)
			}

			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("Kind", out.Kind)
				if out.From != "" {
					s.Row("From", out.From)
				}
				if out.To != "" {
					s.Row("To", out.To)
				}
				if out.Cc != "" {
					s.Row("Cc", out.Cc)
				}
				if out.Subject != "" {
					s.Row("Subject", out.Subject)
				}
				if out.Date != "" {
					s.Row("Date", out.Date)
				}
				if out.ContentType != "" {
					s.Row("Content-Type", out.ContentType)
				}
				if out.MICAlg != "" {
					s.Row("MICAlg", out.MICAlg)
				}
				if out.Cipher != "" {
					s.Row("Cipher", out.Cipher)
				}
				if out.SigningTime != nil {
					s.Row("Signing time", out.SigningTime.Format(time.RFC3339))
				}
				for i, c := range out.Certificates {
					label := fmt.Sprintf("Cert %d", i+1)
					val := c.Subject
					if len(c.Emails) > 0 {
						val += " <" + strings.Join(c.Emails, ", ") + ">"
					}
					s.Row(label, val)
				}
				for i, r := range out.Recipients {
					label := fmt.Sprintf("Recipient %d", i+1)
					id := r.Serial
					if id == "" {
						id = "ski:" + r.SubjectKeyID
					}
					s.Row(label, fmt.Sprintf("%s (%s, %s)", r.Type, r.Algorithm, id))
				}
				return s.Flush()
			})
		},
	}
	return cmd
}
