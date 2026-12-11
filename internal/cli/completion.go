package cli

import (
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"
)

var (
	cipherCompletions = []string{
		"aes256-cbc\tAES-256-CBC (RFC 5652 EnvelopedData, widest compatibility)",
		"aes128-cbc\tAES-128-CBC (RFC 5652 EnvelopedData)",
		"aes256-gcm\tAES-256-GCM (RFC 5083 AuthEnvelopedData, authenticated)",
		"aes128-gcm\tAES-128-GCM (RFC 5083 AuthEnvelopedData, authenticated)",
	}
	hashCompletions = []string{
		"sha256\tSHA-256 (default)",
		"sha384\tSHA-384",
		"sha512\tSHA-512",
	}
	tlsCompletions = []string{
		"starttls\tMandatory STARTTLS upgrade (default, port 587)",
		"implicit\tImplicit TLS / SMTPS (port 465)",
		"none\tPlaintext SMTP (local relay only)",
	}
	signSlotCompletions = []string{
		"9c\tDigital Signature (default)",
		"9a\tPIV Authentication",
		"9e\tCard Authentication",
	}
	decryptSlotCompletions = []string{
		"9d\tKey Management (default)",
		"82\tRetired Key Management 1",
		"83\tRetired Key Management 2",
		"84\tRetired Key Management 3",
		"85\tRetired Key Management 4",
		"86\tRetired Key Management 5",
		"87\tRetired Key Management 6",
		"88\tRetired Key Management 7",
		"89\tRetired Key Management 8",
		"8a\tRetired Key Management 9",
		"8b\tRetired Key Management 10",
		"8c\tRetired Key Management 11",
		"8d\tRetired Key Management 12",
		"8e\tRetired Key Management 13",
		"8f\tRetired Key Management 14",
		"90\tRetired Key Management 15",
		"91\tRetired Key Management 16",
		"92\tRetired Key Management 17",
		"93\tRetired Key Management 18",
		"94\tRetired Key Management 19",
		"95\tRetired Key Management 20",
	}
	mtlsSlotCompletions = []string{
		"9a\tPIV Authentication (default)",
		"9c\tDigital Signature",
		"9e\tCard Authentication",
	}
	smtpPortCompletions = []string{
		"587\tSubmission with STARTTLS (default)",
		"465\tImplicit TLS / SMTPS",
		"25\tPlaintext SMTP",
	}
)

func (a *App) completeCertEmails(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	st, err := a.store()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	emails, err := st.Emails()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return emails, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeAccounts(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return a.AccountNames, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) wireCompletions(root *cobra.Command) {
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config":         cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader":         cobrax.CompleteReaders(listReaders),
		"account":        a.completeAccounts,
		"certs-dir":      cobrax.CompleteDirs(),
		"to":             a.completeCertEmails,
		"cc":             a.completeCertEmails,
		"bcc":            a.completeCertEmails,
		"cipher":         cobrax.CompleteStatic(cipherCompletions...),
		"hash":           cobrax.CompleteStatic(hashCompletions...),
		"tls":            cobrax.CompleteStatic(tlsCompletions...),
		"mtls-slot":      cobrax.CompleteStatic(mtlsSlotCompletions...),
		"smtp-port":      cobrax.CompleteStatic(smtpPortCompletions...),
		"recipient-cert": cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"ca-cert":        cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"roots":          cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"intermediates":  cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"crl":            cobrax.CompleteFileExts("crl", "pem", "der"),
		"html":           cobrax.CompleteFileExts("html", "htm"),
		"body-file":      cobrax.CompleteFileExts(),
		"attach":         cobrax.CompleteFileExts(),
	})

	emailOutComp := cobrax.CompleteFileExts("eml", "msg", "txt")

	if cmd, _, err := root.Find([]string{"send"}); err == nil && cmd != root {
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(signSlotCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("out", emailOutComp)
	}

	if cmd, _, err := root.Find([]string{"sign"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("eml", "msg", "txt"))
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(signSlotCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("out", emailOutComp)
	}

	if cmd, _, err := root.Find([]string{"encrypt"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("eml", "msg", "txt"))
		_ = cmd.RegisterFlagCompletionFunc("out", emailOutComp)
	}

	if cmd, _, err := root.Find([]string{"verify"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("eml", "msg", "p7m", "p7s"))
		_ = cmd.RegisterFlagCompletionFunc("out", emailOutComp)
	}

	if cmd, _, err := root.Find([]string{"decrypt"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("eml", "msg", "p7m"))
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(decryptSlotCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("out", emailOutComp)
	}

	if cmd, _, err := root.Find([]string{"inspect"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("eml", "msg", "p7m", "p7s", "p7c"))
	}

	if cmd, _, err := root.Find([]string{"certs", "import"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteFileExts("pem", "crt", "cer", "der", "p7c", "p7s", "eml")
	}

	if cmd, _, err := root.Find([]string{"certs", "export"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = func(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return a.completeCertEmails(c, args, toComplete)
		}
		_ = cmd.RegisterFlagCompletionFunc("out", cobrax.CompleteFileExts("pem", "crt"))
	}

	if cmd, _, err := root.Find([]string{"certs", "remove"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = func(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return a.completeCertEmails(c, args, toComplete)
		}
	}
}

func attachExamples(root *cobra.Command) {
	cobrax.AttachExamples(root, map[string]string{
		"epost send": `# Sign with PIV slot 9C and send over STARTTLS
epost send --to bob@example.com --subject "Hello" --body "Signed with PIV" --sign --smtp-host smtp.example.com --smtp-user alice@example.com

# Sign-then-encrypt with AES-256-GCM, RFC 9788 protected headers, and encrypt-to-self (dry run)
epost send --to bob@example.com --subject "Confidential" --body "Top secret" --sign --encrypt --encrypt-to-self --protect-headers --cipher aes256-gcm --dry-run`,

		"epost sign": `# Detached S/MIME sign a message from stdin using PIV slot 9C
epost sign < draft.eml > signed.eml`,

		"epost encrypt": `# Encrypt an email for a stored recipient using AES-256-GCM and RFC 9788 protected headers
epost encrypt --to bob@example.com --cipher aes256-gcm --protect-headers draft.eml -o encrypted.eml`,

		"epost verify": `# Verify an S/MIME signed message against a custom CA bundle
epost verify --roots ca.pem signed.eml`,

		"epost decrypt": `# Decrypt using PIV slot 9D or any retired slot (82-95) and verify the inner signature
epost decrypt --verify --roots ca.pem encrypted.eml`,

		"epost certs import": `# Import a recipient certificate from a PEM file or a received signed email
epost certs import bob.pem received-signed.eml`,
	})
}
