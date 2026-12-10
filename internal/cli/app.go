// Package cli implements the epost command-line interface.
package cli

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/epost/internal/certstore"
	"github.com/smartcard-go/epost/internal/smtpclient"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/smime"
	"github.com/spf13/cobra"
)

// App holds the runtime configuration and I/O streams for one CLI invocation.
// Zero global mutable state is kept between runs.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	Prompter   termio.Prompter
	IsTerminal func(io.Writer) bool

	// Global persistent flags / resolved config.
	ConfigFile string
	ConfigUsed string
	Account    string
	Reader     string
	CertsDir   string
	JSON       bool
	Verbose    bool
	Trace      bool

	// Resolved account / SMTP defaults from config/env.
	Resolved AccountConfig

	// Available account names from the config file (for shell completions).
	AccountNames []string
}

// NewApp returns an App wired to standard OS streams and terminal prompts.
func NewApp() *App {
	return &App{
		In:         os.Stdin,
		Out:        os.Stdout,
		Err:        os.Stderr,
		Prompter:   termio.NewPrompter(),
		IsTerminal: termio.DefaultIsTerminal,
	}
}

// Main runs the epost CLI with SIGINT cancellation and returns the process exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	app := NewApp()
	err := app.Run(ctx, args)
	if err == nil {
		return clierr.ExitOK
	}
	if errors.Is(err, cobrax.ErrHelpShown) {
		return clierr.ExitUsage
	}
	return clierr.ExitCode(err, classifyError)
}

func classifyError(err error) (int, bool) {
	switch {
	case errors.Is(err, pcsc.ErrNoReadersAvailable), errors.Is(err, pcsc.ErrNoSmartcard):
		return clierr.ExitNoCard, true
	case errors.Is(err, smime.ErrVerification), errors.Is(err, smime.ErrSenderMismatch), errors.Is(err, cms.ErrVerification):
		return clierr.ExitNotVerified, true
	default:
		return 0, false
	}
}

// Run builds the Cobra command tree and executes args.
func (a *App) Run(ctx context.Context, args []string) error {
	root := a.rootCmd()
	return cobrax.Execute(ctx, root, args, a.Err)
}

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "epost",
		Short: "Send, sign, encrypt, verify, and decrypt S/MIME email with a PIV smart card",
		Long: "epost composes and sends email over SMTP and performs pure-Go S/MIME 4.0 " +
			"(RFC 8551) signing, verification, encryption, and decryption with any " +
			"SP 800-73-5 PIV smart card.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			// Skip config loading for Cobra's built-in completion helpers if needed,
			// though loading config cleanly also lets completions see account names.
			return a.loadConfig(cmd)
		},
	}

	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "smart card reader name, substring, or 0-based index")
	pf.StringVar(&a.Account, "account", "", "named account profile from config file")
	pf.StringVar(&a.CertsDir, "certs-dir", "", "recipient certificate store directory")
	pf.BoolVar(&a.JSON, "json", false, "emit machine-readable JSON output")
	pf.BoolVarP(&a.Verbose, "verbose", "v", false, "show extra details")
	pf.BoolVar(&a.Trace, "trace", false, "trace ISO 7816-4 APDUs to stderr (secrets redacted)")

	root.AddCommand(
		a.sendCmd(),
		a.signCmd(),
		a.encryptCmd(),
		a.verifyCmd(),
		a.decryptCmd(),
		a.inspectCmd(),
		a.certsCmd(),
		a.readersCmd(),
		a.configCmd(),
	)

	a.wireCompletions(root)
	attachExamples(root)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func (a *App) report(v any, text func(io.Writer) error) error {
	if a.JSON {
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	return text(a.Out)
}

func (a *App) store() (*certstore.Store, error) {
	if dir := strings.TrimSpace(a.CertsDir); dir != "" {
		return certstore.New(dir), nil
	}
	dir, err := certstore.DefaultDir()
	if err != nil {
		return nil, err
	}
	return certstore.New(dir), nil
}

func parseCipher(name string) (cms.ContentCipher, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "aes256-cbc", "aes-256-cbc":
		return cms.AES256CBC, nil
	case "aes128-cbc", "aes-128-cbc":
		return cms.AES128CBC, nil
	case "aes256-gcm", "aes-256-gcm":
		return cms.AES256GCM, nil
	case "aes128-gcm", "aes-128-gcm":
		return cms.AES128GCM, nil
	default:
		return 0, clierr.Usage("unsupported cipher %q (want aes256-cbc, aes128-cbc, aes256-gcm, or aes128-gcm)", name)
	}
}

func parseHash(name string) (crypto.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "sha256", "sha-256":
		return crypto.SHA256, nil
	case "sha384", "sha-384":
		return crypto.SHA384, nil
	case "sha512", "sha-512":
		return crypto.SHA512, nil
	default:
		return 0, clierr.Usage("unsupported digest %q (want sha256, sha384, or sha512)", name)
	}
}

func parseSlot(name string) (piv.Slot, error) {
	s := strings.TrimSpace(name)
	if s == "" {
		return 0, nil
	}
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(s)); err != nil {
		return 0, clierr.Usage("invalid PIV slot %q: %v", name, err)
	}
	return slot, nil
}

func parseTLSMode(name string) (smtpclient.TLSMode, error) {
	mode, err := smtpclient.ParseTLSMode(name)
	if err != nil {
		return "", clierr.Usage("%v", err)
	}
	return mode, nil
}

func readMessageInput(r io.Reader, cmdPath, path string) ([]byte, error) {
	if path == "" || path == "-" {
		return termio.Input(r, cmdPath, "-")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}
