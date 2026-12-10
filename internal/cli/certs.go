package cli

import (
	"encoding/pem"
	"fmt"
	"io"
	"time"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/spf13/cobra"
)

// StoredCertJSON is emitted by `epost certs list --json` and `import --json`.
type StoredCertJSON struct {
	Email       string    `json:"email"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	PublicKey   string    `json:"public_key"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"`
	Path        string    `json:"path,omitempty"`
}

func (a *App) certsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "certs",
		Short: "manage the local S/MIME recipient certificate store",
	}

	cmd.AddCommand(
		a.certsListCmd(),
		a.certsImportCmd(),
		a.certsExportCmd(),
		a.certsRemoveCmd(),
	)
	return cmd
}

func (a *App) certsListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list stored recipient certificates",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			entries, err := st.List()
			if err != nil {
				return err
			}
			rows := make([]StoredCertJSON, 0, len(entries))
			for _, e := range entries {
				rows = append(rows, StoredCertJSON{
					Email:       e.Email,
					Subject:     e.Certificate.Subject.String(),
					Issuer:      e.Certificate.Issuer.String(),
					PublicKey:   sheet.PublicKeyName(e.Certificate.PublicKey),
					NotAfter:    e.Certificate.NotAfter.UTC(),
					Fingerprint: e.Fingerprint,
					Path:        e.Path,
				})
			}
			return a.report(rows, func(w io.Writer) error {
				if len(rows) == 0 {
					_, err := fmt.Fprintln(w, "no recipient certificates stored")
					return err
				}
				now := time.Now()
				s := sheet.New(w)
				s.Header("email", "key", "expires", "subject")
				for _, r := range rows {
					s.Row(r.Email, r.PublicKey, sheet.ExpiresCell(r.NotAfter, now), r.Subject)
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) certsImportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "import <FILE>...",
		Short: "import recipient certificate(s) from PEM, DER, .p7c, or signed .eml files",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			var imported []StoredCertJSON
			for _, p := range args {
				raw, err := readMessageInput(a.In, cmd.CommandPath(), p)
				if err != nil {
					return err
				}
				entries, err := st.ImportBytes(raw)
				if err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				for _, e := range entries {
					imported = append(imported, StoredCertJSON{
						Email:       e.Email,
						Subject:     e.Certificate.Subject.String(),
						Issuer:      e.Certificate.Issuer.String(),
						PublicKey:   sheet.PublicKeyName(e.Certificate.PublicKey),
						NotAfter:    e.Certificate.NotAfter.UTC(),
						Fingerprint: e.Fingerprint,
						Path:        e.Path,
					})
				}
			}
			return a.report(imported, func(w io.Writer) error {
				s := sheet.New(w)
				s.Header("imported", "key", "expires")
				now := time.Now()
				for _, r := range imported {
					s.Row(r.Email, r.PublicKey, sheet.ExpiresCell(r.NotAfter, now))
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) certsExportCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "export <EMAIL>",
		Short: "export a stored recipient certificate in PEM format",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			cert, err := st.Lookup(args[0], time.Now())
			if err != nil {
				return err
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			return termio.Output(a.Out, outPath, pemBytes)
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "write PEM certificate to file (default stdout)")
	return cmd
}

func (a *App) certsRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "remove <EMAIL>",
		Aliases: []string{"rm", "delete"},
		Short:   "remove stored recipient certificate(s) for an email address",
		Args:    cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			n, err := st.Remove(args[0])
			if err != nil {
				return err
			}
			res := struct {
				Email   string `json:"email"`
				Removed int    `json:"removed"`
			}{Email: args[0], Removed: n}
			return a.report(&res, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "removed %d certificate(s) for %s\n", n, args[0])
				return err
			})
		},
	}
}
