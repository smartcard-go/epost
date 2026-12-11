package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/apdutrace"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"
)

type readerRow struct {
	index  int
	reader string
	piv    string
	status string
}

func listReaders() ([]string, error) {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, len(readers))
	for i, r := range readers {
		out[i] = string(r)
	}
	return out, nil
}

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "list attached smart card readers and whether each holds a PIV card",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.ReadersContext(cmd.Context())
			if errors.Is(err, pcsc.ErrNoReadersAvailable) || len(readers) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no readers attached")
				return err
			}
			if err != nil {
				return err
			}
			return writeReaders(cmd.OutOrStdout(), a.readerStatuses(cmd.Context(), readers))
		},
	}
}

func writeReaders(w io.Writer, rows []readerRow) error {
	s := sheet.New(w)
	s.Header("#", "reader", "card")
	for _, r := range rows {
		what := "PIV card (" + r.piv + ")"
		if r.piv == "" {
			what = r.status
		}
		s.Row(strconv.Itoa(r.index), r.reader, what)
	}
	return s.Flush()
}

func (a *App) pickReader(ctx context.Context) (pcsc.Reader, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if errors.Is(err, pcsc.ErrNoReadersAvailable) || len(readers) == 0 {
		return "", clierr.Explain("no reader is attached", clierr.ErrNoCard)
	}
	if err != nil {
		return "", err
	}
	if name := strings.TrimSpace(a.Reader); name != "" {
		names := make([]string, len(readers))
		for i, r := range readers {
			names[i] = string(r)
		}
		selected, err := cobrax.SelectReader(names, name)
		if err != nil {
			return "", err
		}
		return pcsc.Reader(selected), nil
	}
	return a.onlyPIVReader(ctx, readers)
}

func (a *App) onlyPIVReader(ctx context.Context, readers []pcsc.Reader) (pcsc.Reader, error) {
	rows := a.readerStatuses(ctx, readers)
	var withPIV []readerRow
	for _, r := range rows {
		if r.piv != "" {
			withPIV = append(withPIV, r)
		}
	}
	switch len(withPIV) {
	case 0:
		return "", clierr.Explain("no reader holds a card with a PIV application", clierr.ErrNoCard)
	case 1:
		return pcsc.Reader(withPIV[0].reader), nil
	}
	var list strings.Builder
	_ = writeReaders(&list, rows)
	return "", clierr.Usage("%d readers hold a PIV card; choose one with --reader, by its number or name:\n  %s",
		len(withPIV), strings.ReplaceAll(strings.TrimSuffix(list.String(), "\n"), "\n", "\n  "))
}

func (a *App) readerStatuses(ctx context.Context, readers []pcsc.Reader) []readerRow {
	rows := make([]readerRow, 0, len(readers))
	for i, r := range readers {
		if a.Trace && a.Err != nil {
			_, _ = fmt.Fprintf(a.Err, "# looking for a PIV application in %s\n", r)
		}
		var app piv.Application
		err := a.onReader(ctx, r, false, func(card *piv.Card) error {
			app = card.Application()
			return nil
		})
		row := readerRow{index: i, reader: string(r), piv: app.Version.String()}
		if err != nil {
			row.piv, row.status = "", explainReaderError(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func explainReaderError(err error) string {
	switch {
	case errors.Is(err, pcsc.ErrNoSmartcard):
		return "no card"
	case errors.Is(err, clierr.ErrNoCard), errors.Is(err, piv.ErrNotFound):
		return "no PIV application"
	case errors.Is(err, pcsc.ErrSharingViolation):
		return "another application holds the card exclusively"
	case errors.Is(err, pcsc.ErrUnresponsiveCard):
		return "a card is in the reader but does not answer"
	}
	return err.Error()
}

// withCard opens a single PC/SC transaction against the selected PIV card,
// configures PIN prompting (zeroing PINs after verification), and resets the
// card when the transaction ends so verified PIN state never outlives the CLI.
func (a *App) withCard(ctx context.Context, fn func(pcsc.Reader, *piv.Card) error) error {
	reader, err := a.pickReader(ctx)
	if err != nil {
		return err
	}
	return a.onReader(ctx, reader, true, func(card *piv.Card) error {
		card.SetPINPrompt(func(_ context.Context, ref piv.Reference) ([]byte, error) {
			return a.obtainPIN(reader, ref)
		})
		return fn(reader, card)
	})
}

func (a *App) obtainPIN(reader pcsc.Reader, _ piv.Reference) ([]byte, error) {
	if v := os.Getenv("EPOST_PIN"); v != "" {
		return []byte(v), nil
	}
	return a.Prompter.Secret("PIV_PIN", fmt.Sprintf("PIV PIN (%s): ", reader))
}

func (a *App) obtainSMTPPassword(host, user string) ([]byte, error) {
	return a.Prompter.Secret("EPOST_SMTP_PASSWORD", fmt.Sprintf("SMTP password for %s@%s: ", user, host))
}

func (a *App) onReader(ctx context.Context, reader pcsc.Reader, reset bool, fn func(*piv.Card) error) error {
	var connectOpts []pcsc.Option
	if reset {
		// Reset the card on end and close so verified PIN state does not outlive the command.
		connectOpts = []pcsc.Option{
			pcsc.WithEndDisposition(pcsc.Reset),
			pcsc.WithCloseDisposition(pcsc.Reset),
		}
	}
	conn, err := reader.Connect(ctx, connectOpts...)
	if err != nil {
		return fmt.Errorf("%s: %w", reader, err)
	}
	tr := cardTransport{conn: conn}
	if a.Trace {
		tr.trace = a.Err
	}
	ran := false
	_, err = piv.Do(ctx, tr, func(card *piv.Card) (struct{}, error) {
		ran = true
		return struct{}{}, fn(card)
	})
	if err != nil && !ran {
		if errors.Is(err, piv.ErrNotFound) {
			err = fmt.Errorf("%s: no PIV card: %w", reader, clierr.ErrNoCard)
		} else {
			err = fmt.Errorf("%s: no PIV card: %w", reader, err)
		}
	}
	return errors.Join(err, conn.Close())
}

type cardTransport struct {
	conn  *pcsc.Conn
	trace io.Writer
}

func (t cardTransport) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return t.conn.Transact(ctx, func(tx *pcsc.Tx) error {
		var tr piv.Transmitter = tx
		if t.trace != nil {
			tr = apdutrace.Wrap(tx, t.trace, pivSecretAPDU)
		}
		return fn(tr)
	})
}

func pivSecretAPDU(c iso7816.Command) (hideCmd, hideResp bool) {
	switch c.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGetData:
		if isSensitivePIVObject(c.Data) {
			return false, true
		}
	case piv.INSPutData:
		if isSensitivePIVObject(c.Data) {
			return true, false
		}
	case piv.INSGeneralAuthenticate:
		switch s := piv.Slot(c.P2); {
		case s == piv.SlotAdministration:
			return true, true
		case s == piv.SlotCardAuthentication && isSymmetricAlg(piv.Algorithm(c.P1)):
			return true, true
		case s.KeyEstablishment():
			return false, true
		}
	}
	return false, false
}

func isSymmetricAlg(alg piv.Algorithm) bool {
	return alg == piv.TripleDES || alg == piv.AES128 || alg == piv.AES192 || alg == piv.AES256
}

func isSensitivePIVObject(data []byte) bool {
	if len(data) < 5 || data[0] != 0x5C || data[1] != 0x03 {
		return false
	}
	tag := piv.Tag(uint32(data[2])<<16 | uint32(data[3])<<8 | uint32(data[4]))
	return tag == piv.ObjectPairingCode || tag == piv.ObjectPrintedInformation
}
