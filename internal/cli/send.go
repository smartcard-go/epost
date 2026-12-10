package cli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdmail "net/mail"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/epost/internal/certstore"
	"github.com/smartcard-go/epost/internal/mail"
	"github.com/smartcard-go/epost/internal/pivmail"
	"github.com/smartcard-go/epost/internal/smtpclient"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/smime"
	"github.com/spf13/cobra"
)

// SendResultJSON is printed by `epost send --json`.
type SendResultJSON struct {
	From             string   `json:"from"`
	Recipients       []string `json:"recipients"`
	Subject          string   `json:"subject,omitempty"`
	Signed           bool     `json:"signed"`
	Encrypted        bool     `json:"encrypted"`
	ProtectedHeaders bool     `json:"protected_headers"`
	Cipher           string   `json:"cipher,omitempty"`
	DryRun           bool     `json:"dry_run"`
	OutputPath       string   `json:"output_path,omitempty"`
	SMTPHost         string   `json:"smtp_host,omitempty"`
	SMTPPort         int      `json:"smtp_port,omitempty"`
	Bytes            int      `json:"bytes"`
}

func (a *App) sendCmd() *cobra.Command {
	var (
		from               string
		to                 []string
		cc                 []string
		bcc                []string
		replyTo            string
		subject            string
		body               string
		bodyFile           string
		htmlFile           string
		attachments        []string
		doSign             bool
		doEncrypt          bool
		encryptToSelf      bool
		protectHeaders     bool
		cipherName         string
		hashName           string
		opaque             bool
		pkcs1v15           bool
		slotName           string
		recipientCertFiles []string
		dryRun             bool
		outPath            string
		smtpHost           string
		smtpPort           int
		smtpUser           string
		tlsModeName        string
		mtls               bool
		mtlsSlotName       string
		caCertPath         string
		insecureSkipVerify bool
	)

	cmd := &cobra.Command{
		Use:     "send",
		Aliases: []string{"skicka"},
		Short:   "compose, optionally S/MIME sign/encrypt with a PIV card, and send an email",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Apply config defaults for flags not explicitly passed on the command line.
			if !cmd.Flags().Changed("from") && a.Resolved.From != "" {
				from = a.Resolved.From
			}
			if !cmd.Flags().Changed("sign") {
				doSign = a.Resolved.Sign
			}
			if !cmd.Flags().Changed("encrypt") {
				doEncrypt = a.Resolved.Encrypt
			}
			if !cmd.Flags().Changed("encrypt-to-self") {
				encryptToSelf = a.Resolved.EncryptToSelf
			}
			if !cmd.Flags().Changed("protect-headers") {
				protectHeaders = a.Resolved.ProtectHeaders
			}
			if !cmd.Flags().Changed("cipher") && a.Resolved.Cipher != "" {
				cipherName = a.Resolved.Cipher
			}
			if !cmd.Flags().Changed("slot") && a.Resolved.Slot != "" {
				slotName = a.Resolved.Slot
			}
			if !cmd.Flags().Changed("smtp-host") && a.Resolved.SMTPHost != "" {
				smtpHost = a.Resolved.SMTPHost
			}
			if !cmd.Flags().Changed("smtp-port") && a.Resolved.SMTPPort != 0 {
				smtpPort = a.Resolved.SMTPPort
			}
			if !cmd.Flags().Changed("smtp-user") && a.Resolved.SMTPUser != "" {
				smtpUser = a.Resolved.SMTPUser
			}
			if !cmd.Flags().Changed("tls") && a.Resolved.TLS != "" {
				tlsModeName = a.Resolved.TLS
			}
			if !cmd.Flags().Changed("mtls") {
				mtls = a.Resolved.MTLS
			}

			if len(to) == 0 && len(cc) == 0 && len(bcc) == 0 {
				return clierr.Usage("at least one recipient (--to, --cc, or --bcc) is required")
			}

			cipherAlg, err := parseCipher(cipherName)
			if err != nil {
				return err
			}
			hashAlg, err := parseHash(hashName)
			if err != nil {
				return err
			}
			signSlot, err := parseSlot(slotName)
			if err != nil {
				return err
			}
			mtlsSlot, err := parseSlot(mtlsSlotName)
			if err != nil {
				return err
			}
			tlsMode, err := parseTLSMode(tlsModeName)
			if err != nil {
				return err
			}

			// Read body text and optional HTML / attachments.
			textBody := body
			if bodyFile != "" {
				b, err := readMessageInput(a.In, cmd.CommandPath(), bodyFile)
				if err != nil {
					return err
				}
				textBody = string(b)
			} else if textBody == "" && htmlFile == "" && a.In != nil && !termio.IsTerminalReader(a.In) {
				// Allow piping body text on stdin when --body/--body-file is omitted.
				b, err := io.ReadAll(a.In)
				if err != nil {
					return err
				}
				textBody = string(b)
			}

			var htmlBody string
			if htmlFile != "" {
				b, err := os.ReadFile(htmlFile)
				if err != nil {
					return fmt.Errorf("read HTML file %s: %w", htmlFile, err)
				}
				htmlBody = string(b)
			}

			var atts []mail.Attachment
			for _, p := range attachments {
				att, err := mail.AttachmentFromFile(p)
				if err != nil {
					return fmt.Errorf("attach %s: %w", p, err)
				}
				atts = append(atts, att)
			}

			// If signing or encrypt-to-self needs the PIV card, gather certs/sign inside a single transaction.
			ctx := cmd.Context()
			var recipientCerts []*x509.Certificate
			if doEncrypt {
				for _, p := range recipientCertFiles {
					c, err := pki.ReadCertificate(p)
					if err != nil {
						return fmt.Errorf("recipient cert %s: %w", p, err)
					}
					recipientCerts = append(recipientCerts, c)
				}
			}

			var rawMsg []byte
			var envFrom string
			var envRecipients []string

			buildAndResolve := func(signerCert *x509.Certificate, selfEncCert *x509.Certificate) error {
				if strings.TrimSpace(from) == "" && signerCert != nil {
					if emails := certstore.CertEmails(signerCert); len(emails) > 0 {
						if signerCert.Subject.CommonName != "" {
							from = (&stdmail.Address{Name: signerCert.Subject.CommonName, Address: emails[0]}).String()
						} else {
							from = emails[0]
						}
					}
				}
				if strings.TrimSpace(from) == "" {
					return clierr.Usage("--from is required (or pass --sign with a PIV certificate containing an email SAN)")
				}

				msg := &mail.Message{
					From:        from,
					To:          to,
					Cc:          cc,
					Bcc:         bcc,
					ReplyTo:     replyTo,
					Subject:     subject,
					TextBody:    textBody,
					HTMLBody:    htmlBody,
					Attachments: atts,
				}
				var err error
				envFrom, envRecipients, err = msg.Envelope()
				if err != nil {
					return clierr.Usage("%v", err)
				}

				// Validate From matches signer certificate SAN before signing/sending.
				if signerCert != nil {
					emails := certstore.CertEmails(signerCert)
					if len(emails) > 0 && !slices.Contains(emails, strings.ToLower(envFrom)) {
						return fmt.Errorf("%w: --from %q does not match PIV signing certificate emails %v", smime.ErrSenderMismatch, envFrom, emails)
					}
				}

				rawMsg, err = msg.Build()
				if err != nil {
					return err
				}

				if doEncrypt {
					// Look up any recipient emails not already covered by explicit --recipient-cert files.
					st, err := a.store()
					if err != nil {
						return err
					}
					now := time.Now()
					for _, rcpt := range envRecipients {
						if hasCertForEmail(recipientCerts, rcpt) {
							continue
						}
						cert, err := st.Lookup(rcpt, now)
						if err != nil {
							return fmt.Errorf("no encryption certificate found for %s (import one with `epost certs import` or pass --recipient-cert): %w", rcpt, err)
						}
						recipientCerts = append(recipientCerts, cert)
					}
					if selfEncCert != nil {
						recipientCerts = appendUniqueCert(recipientCerts, selfEncCert)
					}
					if len(recipientCerts) == 0 {
						return clierr.Usage("no recipient certificates available for --encrypt")
					}
				}
				return nil
			}

			if doSign || (doEncrypt && encryptToSelf) {
				err := a.withCard(ctx, func(_ pcsc.Reader, card *piv.Card) error {
					var signerCert *x509.Certificate
					var signerKey *piv.Key
					var selfEncCert *x509.Certificate
					var err error

					if doSign {
						signerCert, signerKey, err = pivmail.SigningKey(ctx, card, signSlot)
						if err != nil {
							return err
						}
					}
					if doEncrypt && encryptToSelf {
						selfEncCert, err = card.Certificate(ctx, piv.SlotKeyManagement)
						if err != nil {
							return fmt.Errorf("piv: read slot 9D certificate for --encrypt-to-self: %w", err)
						}
					}
					if err := buildAndResolve(signerCert, selfEncCert); err != nil {
						return err
					}

					signOpts := smime.SignOptions{
						Hash:           hashAlg,
						Opaque:         opaque,
						ProtectHeaders: protectHeaders,
					}
					encOpts := smime.EncryptOptions{
						Cipher:         cipherAlg,
						UsePKCS1v15:    pkcs1v15,
						ProtectHeaders: protectHeaders,
					}
					switch {
					case doSign && doEncrypt:
						rawMsg, err = smime.SignAndEncrypt(rawMsg, signerCert, signerKey.Signer(ctx), recipientCerts, smime.SignAndEncryptOptions{
							Sign:    signOpts,
							Encrypt: encOpts,
						})
					case doSign:
						rawMsg, err = smime.Sign(rawMsg, signerCert, signerKey.Signer(ctx), signOpts)
					case doEncrypt:
						rawMsg, err = smime.Encrypt(rawMsg, recipientCerts, encOpts)
					}
					return err
				})
				if err != nil {
					return err
				}
			} else {
				if err := buildAndResolve(nil, nil); err != nil {
					return err
				}
				if doEncrypt {
					rawMsg, err = smime.Encrypt(rawMsg, recipientCerts, smime.EncryptOptions{
						Cipher:         cipherAlg,
						UsePKCS1v15:    pkcs1v15,
						ProtectHeaders: protectHeaders,
					})
					if err != nil {
						return err
					}
				}
			}

			// Save to file if --out was requested.
			if outPath != "" {
				if err := termio.Output(a.Out, outPath, rawMsg); err != nil {
					return err
				}
			}

			// Dry-run: emit MIME message (or JSON summary) without contacting SMTP.
			if dryRun {
				if a.JSON {
					res := SendResultJSON{
						From:             envFrom,
						Recipients:       envRecipients,
						Subject:          subject,
						Signed:           doSign,
						Encrypted:        doEncrypt,
						ProtectedHeaders: protectHeaders,
						DryRun:           true,
						OutputPath:       outPath,
						Bytes:            len(rawMsg),
					}
					if doEncrypt {
						res.Cipher = cipherAlg.String()
					}
					return a.report(&res, func(io.Writer) error { return nil })
				}
				if outPath == "" {
					_, err := a.Out.Write(rawMsg)
					return err
				}
				return nil
			}

			if strings.TrimSpace(smtpHost) == "" {
				return clierr.Usage("--smtp-host is required to send (or pass --dry-run / --out to inspect without sending)")
			}

			var rootCAs *x509.CertPool
			if caCertPath != "" {
				rootCAs, err = pki.CertPool(caCertPath)
				if err != nil {
					return fmt.Errorf("read --ca-cert: %w", err)
				}
			}

			var smtpPassword []byte
			if smtpUser != "" {
				smtpPassword, err = a.obtainSMTPPassword(smtpHost, smtpUser)
				if err != nil {
					return err
				}
				defer clear(smtpPassword)
			}

			smtpCfg := smtpclient.Config{
				Host:               smtpHost,
				Port:               smtpPort,
				TLSMode:            tlsMode,
				Username:           smtpUser,
				Password:           smtpPassword,
				RootCAs:            rootCAs,
				InsecureSkipVerify: insecureSkipVerify,
			}
			env := smtpclient.Envelope{
				From:       envFrom,
				Recipients: envRecipients,
			}

			if mtls {
				err = a.withCard(ctx, func(_ pcsc.Reader, card *piv.Card) error {
					tlsCert, err := pivmail.TLSClientCertificate(ctx, card, mtlsSlot)
					if err != nil {
						return err
					}
					smtpCfg.ClientCertificates = []tls.Certificate{tlsCert}
					return smtpclient.Send(ctx, smtpCfg, env, rawMsg)
				})
			} else {
				err = smtpclient.Send(ctx, smtpCfg, env, rawMsg)
			}
			if err != nil {
				return err
			}

			res := SendResultJSON{
				From:             envFrom,
				Recipients:       envRecipients,
				Subject:          subject,
				Signed:           doSign,
				Encrypted:        doEncrypt,
				ProtectedHeaders: protectHeaders,
				DryRun:           false,
				OutputPath:       outPath,
				SMTPHost:         smtpHost,
				SMTPPort:         smtpPort,
				Bytes:            len(rawMsg),
			}
			if doEncrypt {
				res.Cipher = cipherAlg.String()
			}
			return a.report(&res, func(w io.Writer) error {
				s := sheet.New(w)
				s.Row("Status", "sent")
				s.Row("From", res.From)
				s.Row("To", strings.Join(res.Recipients, ", "))
				if res.Subject != "" {
					s.Row("Subject", res.Subject)
				}
				if res.Signed {
					s.Row("Signed", "yes (S/MIME)")
				}
				if res.Encrypted {
					s.Row("Encrypted", "yes ("+res.Cipher+")")
				}
				if res.ProtectedHeaders {
					s.Row("Protected headers", "RFC 9788")
				}
				s.Row("SMTP", smtpHost)
				return s.Flush()
			})
		},
	}

	f := cmd.Flags()
	f.StringVar(&from, "from", "", "sender email address (defaults to PIV 9C certificate email when --sign is set)")
	f.StringSliceVar(&to, "to", nil, "recipient email address(es)")
	f.StringSliceVar(&cc, "cc", nil, "CC recipient email address(es)")
	f.StringSliceVar(&bcc, "bcc", nil, "BCC recipient email address(es)")
	f.StringVar(&replyTo, "reply-to", "", "Reply-To header address")
	f.StringVarP(&subject, "subject", "s", "", "email subject")
	f.StringVar(&body, "body", "", "plain-text message body")
	f.StringVar(&bodyFile, "body-file", "", "read plain-text body from file ('-' for stdin)")
	f.StringVar(&htmlFile, "html", "", "read HTML message body from file")
	f.StringSliceVar(&attachments, "attach", nil, "file attachment path(s)")
	f.BoolVar(&doSign, "sign", false, "sign the message with the PIV card (slot 9C by default)")
	f.BoolVar(&doEncrypt, "encrypt", false, "encrypt the message for all recipients using S/MIME")
	f.BoolVar(&encryptToSelf, "encrypt-to-self", false, "also encrypt to the PIV card's key management slot (9D)")
	f.BoolVar(&protectHeaders, "protect-headers", false, "protect email headers per RFC 9788 (message/rfc822)")
	f.StringVar(&cipherName, "cipher", "aes256-cbc", "encryption cipher: aes256-cbc, aes128-cbc, aes256-gcm, aes128-gcm")
	f.StringVar(&hashName, "hash", "sha256", "signing digest: sha256, sha384, sha512")
	f.BoolVar(&opaque, "opaque", false, "emit opaque application/pkcs7-mime instead of multipart/signed")
	f.BoolVar(&pkcs1v15, "pkcs1v15", false, "use legacy RSA PKCS#1 v1.5 key transport instead of RSA-OAEP SHA-256")
	f.StringVar(&slotName, "slot", "9c", "PIV signing slot (default 9c)")
	f.StringSliceVar(&recipientCertFiles, "recipient-cert", nil, "explicit recipient X.509 certificate file(s) for --encrypt")
	f.BoolVar(&dryRun, "dry-run", false, "compose and protect the message without sending over SMTP")
	f.StringVarP(&outPath, "out", "o", "", "write the final RFC 5322 / S/MIME message to file")
	f.StringVar(&smtpHost, "smtp-host", "", "SMTP server hostname")
	f.IntVar(&smtpPort, "smtp-port", 0, "SMTP server port (default 587 for starttls, 465 for implicit, 25 for none)")
	f.StringVar(&smtpUser, "smtp-user", "", "SMTP authentication username")
	f.StringVar(&tlsModeName, "tls", "starttls", "SMTP TLS mode: starttls, implicit, none")
	f.BoolVar(&mtls, "mtls", false, "authenticate to the SMTP server using a PIV client certificate (slot 9A)")
	f.StringVar(&mtlsSlotName, "mtls-slot", "9a", "PIV slot for SMTP mutual TLS client certificate")
	f.StringVar(&caCertPath, "ca-cert", "", "custom CA certificate bundle for verifying the SMTP server TLS certificate")
	f.BoolVar(&insecureSkipVerify, "insecure-skip-verify", false, "skip SMTP server TLS certificate verification (unsafe)")

	return cmd
}

func hasCertForEmail(certs []*x509.Certificate, email string) bool {
	want := strings.ToLower(strings.TrimSpace(email))
	for _, c := range certs {
		if slices.Contains(certstore.CertEmails(c), want) {
			return true
		}
	}
	return false
}

func appendUniqueCert(certs []*x509.Certificate, c *x509.Certificate) []*x509.Certificate {
	if c == nil {
		return certs
	}
	fp := certstore.Fingerprint(c)
	for _, existing := range certs {
		if certstore.Fingerprint(existing) == fp {
			return certs
		}
	}
	return append(certs, c)
}

// Keep errors import used if needed in future expansions.
var _ = errors.Is
