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
	}
	mtlsSlotCompletions = []string{
		"9a\tPIV Authentication (default)",
		"9c\tDigital Signature",
		"9e\tCard Authentication",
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
	_ = root.RegisterFlagCompletionFunc("reader", cobrax.CompleteReaders(listReaders))
	_ = root.RegisterFlagCompletionFunc("account", a.completeAccounts)
	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.MarkPersistentFlagDirname("certs-dir")

	if cmd, _, err := root.Find([]string{"send"}); err == nil && cmd != root {
		_ = cmd.RegisterFlagCompletionFunc("to", a.completeCertEmails)
		_ = cmd.RegisterFlagCompletionFunc("cc", a.completeCertEmails)
		_ = cmd.RegisterFlagCompletionFunc("bcc", a.completeCertEmails)
		_ = cmd.RegisterFlagCompletionFunc("cipher", cobrax.CompleteStatic(cipherCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("hash", cobrax.CompleteStatic(hashCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("tls", cobrax.CompleteStatic(tlsCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(signSlotCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("mtls-slot", cobrax.CompleteStatic(mtlsSlotCompletions...))
		_ = cmd.MarkFlagFilename("recipient-cert", "pem", "crt", "cer", "der")
		_ = cmd.MarkFlagFilename("ca-cert", "pem", "crt")
		_ = cmd.MarkFlagFilename("html", "html", "htm")
		_ = cmd.MarkFlagFilename("body-file")
		_ = cmd.MarkFlagFilename("attach")
		_ = cmd.MarkFlagFilename("out", "eml")
	}

	if cmd, _, err := root.Find([]string{"sign"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(signSlotCompletions...))
		_ = cmd.RegisterFlagCompletionFunc("hash", cobrax.CompleteStatic(hashCompletions...))
		_ = cmd.MarkFlagFilename("out", "eml")
	}

	if cmd, _, err := root.Find([]string{"encrypt"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.RegisterFlagCompletionFunc("to", a.completeCertEmails)
		_ = cmd.RegisterFlagCompletionFunc("cipher", cobrax.CompleteStatic(cipherCompletions...))
		_ = cmd.MarkFlagFilename("recipient-cert", "pem", "crt", "cer", "der")
		_ = cmd.MarkFlagFilename("out", "eml")
	}

	if cmd, _, err := root.Find([]string{"verify"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.MarkFlagFilename("roots", "pem", "crt")
		_ = cmd.MarkFlagFilename("intermediates", "pem", "crt")
		_ = cmd.MarkFlagFilename("crl", "crl", "pem", "der")
		_ = cmd.MarkFlagFilename("out", "eml")
	}

	if cmd, _, err := root.Find([]string{"decrypt"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(decryptSlotCompletions...))
		_ = cmd.MarkFlagFilename("roots", "pem", "crt")
		_ = cmd.MarkFlagFilename("intermediates", "pem", "crt")
		_ = cmd.MarkFlagFilename("out", "eml")
	}

	if cmd, _, err := root.Find([]string{"inspect"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
	}

	if cmd, _, err := root.Find([]string{"certs", "import"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return []string{"pem", "crt", "cer", "der", "p7c", "p7s", "eml"}, cobra.ShellCompDirectiveFilterFileExt
		}
	}

	if cmd, _, err := root.Find([]string{"certs", "export"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = func(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return a.completeCertEmails(c, args, toComplete)
		}
		_ = cmd.MarkFlagFilename("out", "pem", "crt")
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
