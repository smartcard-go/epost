package cli

import (
	"encoding/pem"
	"fmt"
	"time"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/epost/internal/certstore"
	"github.com/spf13/cobra"
)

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
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			entries, err := st.List()
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no recipient certificates stored")
				return err
			}
			now := time.Now()
			s := sheet.New(cmd.OutOrStdout())
			s.Header("email", "key", "expires", "subject")
			for _, e := range entries {
				s.Row(
					e.Email,
					sheet.PublicKeyName(e.Certificate.PublicKey),
					sheet.ExpiresCell(e.Certificate.NotAfter, now),
					e.Certificate.Subject.String(),
				)
			}
			return s.Flush()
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
			var imported []certstore.Entry
			for _, p := range args {
				raw, err := readMessageInput(cmd.InOrStdin(), cmd.CommandPath(), p)
				if err != nil {
					return err
				}
				entries, err := st.ImportBytes(raw)
				if err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				imported = append(imported, entries...)
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("imported", "key", "expires")
			now := time.Now()
			for _, e := range imported {
				s.Row(e.Email, sheet.PublicKeyName(e.Certificate.PublicKey), sheet.ExpiresCell(e.Certificate.NotAfter, now))
			}
			return s.Flush()
		},
	}
}

func (a *App) certsExportCmd() *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "export <EMAIL>",
		Short: "export a stored recipient certificate in PEM format",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			cert, err := st.Lookup(args[0], time.Now())
			if err != nil {
				return err
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			return termio.Output(cmd.OutOrStdout(), outPath, pemBytes)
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
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.store()
			if err != nil {
				return err
			}
			n, err := st.Remove(args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "removed %d certificate(s) for %s\n", n, args[0])
			return err
		},
	}
}
