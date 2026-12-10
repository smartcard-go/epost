package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var epostForbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"password",
		"smtp_password",
		"smtp-password",
		"passphrase",
		"piv_pin",
		"piv-pin",
		"epost_pin",
		"epost-pin",
		"pin",
		"puk",
		"admin_key",
		"admin-key",
		"private_key",
		"private-key",
	},
)

// AccountConfig holds non-secret account and SMTP settings resolved from the
// config file, environment variables, and defaults.
type AccountConfig struct {
	From           string `json:"from,omitempty"`
	SMTPHost       string `json:"smtp_host,omitempty"`
	SMTPPort       int    `json:"smtp_port,omitempty"`
	SMTPUser       string `json:"smtp_user,omitempty"`
	TLS            string `json:"tls,omitempty"`
	MTLS           bool   `json:"mtls,omitempty"`
	Sign           bool   `json:"sign,omitempty"`
	Encrypt        bool   `json:"encrypt,omitempty"`
	EncryptToSelf  bool   `json:"encrypt_to_self,omitempty"`
	ProtectHeaders bool   `json:"protect_headers,omitempty"`
	Cipher         string `json:"cipher,omitempty"`
	Slot           string `json:"slot,omitempty"`
	Reader         string `json:"reader,omitempty"`
}

// ResolvedConfigJSON is the non-secret configuration summary printed by
// `epost config show`.
type ResolvedConfigJSON struct {
	ConfigFile string        `json:"config_file,omitempty"`
	Account    string        `json:"account,omitempty"`
	Accounts   []string      `json:"accounts,omitempty"`
	Reader     string        `json:"reader,omitempty"`
	CertsDir   string        `json:"certs_dir,omitempty"`
	JSON       bool          `json:"json"`
	Verbose    bool          `json:"verbose"`
	Trace      bool          `json:"trace"`
	Settings   AccountConfig `json:"settings"`
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("EPOST_CONFIG")
	}

	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "epost",
		EnvPrefix:     "EPOST",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"tls": "starttls", "cipher": "aes256-cbc"},
		ForbiddenKeys: epostForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}

	// Also reject secret keys nested inside any accounts.<name>.* block.
	if err := rejectNestedAccountSecrets(v); err != nil {
		return err
	}

	a.ConfigUsed = usedFile
	a.JSON = v.GetBool("json")
	a.Verbose = v.GetBool("verbose")
	a.Trace = v.GetBool("trace")
	a.CertsDir = v.GetString("certs-dir")
	if a.CertsDir == "" {
		a.CertsDir = v.GetString("certs_dir")
	}

	a.AccountNames = listAccountNames(v)
	accountName := strings.TrimSpace(v.GetString("account"))
	if accountName == "" {
		accountName = strings.TrimSpace(v.GetString("default_account"))
	}
	a.Account = accountName

	resolved := AccountConfig{
		From:           firstString(v, "from"),
		SMTPHost:       firstString(v, "smtp_host", "smtp-host"),
		SMTPPort:       firstInt(v, "smtp_port", "smtp-port"),
		SMTPUser:       firstString(v, "smtp_user", "smtp-user"),
		TLS:            firstString(v, "tls"),
		MTLS:           v.GetBool("mtls"),
		Sign:           v.GetBool("sign"),
		Encrypt:        v.GetBool("encrypt"),
		EncryptToSelf:  v.GetBool("encrypt_to_self") || v.GetBool("encrypt-to-self"),
		ProtectHeaders: v.GetBool("protect_headers") || v.GetBool("protect-headers"),
		Cipher:         firstString(v, "cipher"),
		Slot:           firstString(v, "slot"),
		Reader:         firstString(v, "reader"),
	}

	if accountName != "" {
		sub := v.Sub("accounts." + accountName)
		if sub == nil {
			if cmd.Flags().Changed("account") || os.Getenv("EPOST_ACCOUNT") != "" {
				return clierr.Usage("unknown account %q in config (available: %s)", accountName, strings.Join(a.AccountNames, ", "))
			}
		} else {
			overlayAccount(&resolved, sub)
		}
	}

	// Environment variables always override config-file account profiles.
	if env := os.Getenv("EPOST_FROM"); env != "" {
		resolved.From = env
	}
	if env := os.Getenv("EPOST_SMTP_HOST"); env != "" {
		resolved.SMTPHost = env
	}
	if env := os.Getenv("EPOST_SMTP_PORT"); env != "" {
		if p, err := strconv.Atoi(env); err == nil {
			resolved.SMTPPort = p
		}
	}
	if env := os.Getenv("EPOST_SMTP_USER"); env != "" {
		resolved.SMTPUser = env
	}
	if env := os.Getenv("EPOST_TLS"); env != "" {
		resolved.TLS = env
	}
	if env := os.Getenv("EPOST_CIPHER"); env != "" {
		resolved.Cipher = env
	}

	a.Resolved = resolved

	// Reader precedence: explicit --reader flag > EPOST_READER > PIV_READER > account reader > top-level reader.
	if !cmd.Flags().Changed("reader") {
		switch {
		case os.Getenv("EPOST_READER") != "":
			a.Reader = os.Getenv("EPOST_READER")
		case os.Getenv("PIV_READER") != "":
			a.Reader = os.Getenv("PIV_READER")
		case resolved.Reader != "":
			a.Reader = resolved.Reader
		default:
			a.Reader = v.GetString("reader")
		}
	}

	return nil
}

func rejectNestedAccountSecrets(v *viper.Viper) error {
	for _, key := range v.AllKeys() {
		parts := strings.Split(strings.ToLower(key), ".")
		last := parts[len(parts)-1]
		for _, bad := range epostForbiddenSecretKeys {
			if last == strings.ToLower(bad) && strings.TrimSpace(fmt.Sprint(v.Get(key))) != "" {
				return clierr.Usage("config file must not store secret key %q; pass secrets via environment variable or interactive prompt", key)
			}
		}
	}
	return nil
}

func listAccountNames(v *viper.Viper) []string {
	raw := v.GetStringMap("accounts")
	if len(raw) == 0 {
		return nil
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func overlayAccount(dst *AccountConfig, sub *viper.Viper) {
	if s := firstString(sub, "from"); s != "" {
		dst.From = s
	}
	if s := firstString(sub, "smtp_host", "smtp-host"); s != "" {
		dst.SMTPHost = s
	}
	if p := firstInt(sub, "smtp_port", "smtp-port"); p != 0 {
		dst.SMTPPort = p
	}
	if s := firstString(sub, "smtp_user", "smtp-user"); s != "" {
		dst.SMTPUser = s
	}
	if s := firstString(sub, "tls"); s != "" {
		dst.TLS = s
	}
	if sub.IsSet("mtls") {
		dst.MTLS = sub.GetBool("mtls")
	}
	if sub.IsSet("sign") {
		dst.Sign = sub.GetBool("sign")
	}
	if sub.IsSet("encrypt") {
		dst.Encrypt = sub.GetBool("encrypt")
	}
	if sub.IsSet("encrypt_to_self") || sub.IsSet("encrypt-to-self") {
		dst.EncryptToSelf = sub.GetBool("encrypt_to_self") || sub.GetBool("encrypt-to-self")
	}
	if sub.IsSet("protect_headers") || sub.IsSet("protect-headers") {
		dst.ProtectHeaders = sub.GetBool("protect_headers") || sub.GetBool("protect-headers")
	}
	if s := firstString(sub, "cipher"); s != "" {
		dst.Cipher = s
	}
	if s := firstString(sub, "slot"); s != "" {
		dst.Slot = s
	}
	if s := firstString(sub, "reader"); s != "" {
		dst.Reader = s
	}
}

func firstString(v *viper.Viper, keys ...string) string {
	for _, k := range keys {
		if s := strings.TrimSpace(v.GetString(k)); s != "" {
			return s
		}
	}
	return ""
}

func firstInt(v *viper.Viper, keys ...string) int {
	for _, k := range keys {
		if n := v.GetInt(k); n != 0 {
			return n
		}
	}
	return 0
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			certsDir := a.CertsDir
			if certsDir == "" {
				if st, err := a.store(); err == nil {
					certsDir = st.Dir
				}
			}
			out := ResolvedConfigJSON{
				ConfigFile: a.ConfigUsed,
				Account:    a.Account,
				Accounts:   a.AccountNames,
				Reader:     a.Reader,
				CertsDir:   certsDir,
				JSON:       a.JSON,
				Verbose:    a.Verbose,
				Trace:      a.Trace,
				Settings:   a.Resolved,
			}
			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				cfgFile := out.ConfigFile
				if cfgFile == "" {
					cfgFile = "(none)"
				}
				s.Row("Config file", cfgFile)
				if out.Account != "" {
					s.Row("Account", out.Account)
				}
				if len(out.Accounts) > 0 {
					s.Row("Accounts", strings.Join(out.Accounts, ", "))
				}
				if out.Reader != "" {
					s.Row("Reader", out.Reader)
				}
				if out.CertsDir != "" {
					s.Row("Certs dir", out.CertsDir)
				}
				if out.Settings.From != "" {
					s.Row("From", out.Settings.From)
				}
				if out.Settings.SMTPHost != "" {
					host := out.Settings.SMTPHost
					if out.Settings.SMTPPort > 0 {
						host = fmt.Sprintf("%s:%d", host, out.Settings.SMTPPort)
					}
					s.Row("SMTP", host)
				}
				if out.Settings.SMTPUser != "" {
					s.Row("SMTP user", out.Settings.SMTPUser)
				}
				if out.Settings.TLS != "" {
					s.Row("TLS", out.Settings.TLS)
				}
				if out.Settings.Cipher != "" {
					s.Row("Cipher", out.Settings.Cipher)
				}
				s.Row("JSON", strconv.FormatBool(out.JSON))
				s.Row("Trace", strconv.FormatBool(out.Trace))
				return s.Flush()
			})
		},
	})
	return cmd
}
