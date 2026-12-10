// Package mail composes RFC 5322 + MIME email messages with plain text, HTML,
// and binary attachments while guarding against header injection.
package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	stdmail "net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Attachment is a file attached to a composed email message.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// AttachmentFromFile reads path from disk and constructs an [Attachment] with
// an inferred MIME Content-Type.
func AttachmentFromFile(path string) (Attachment, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Attachment{}, err
	}
	name := filepath.Base(path)
	ct := mime.TypeByExtension(filepath.Ext(name))
	if ct == "" {
		ct = "application/octet-stream"
	}
	return Attachment{
		Filename:    name,
		ContentType: ct,
		Data:        data,
	}, nil
}

// Message describes an outgoing RFC 5322 message before S/MIME protection.
type Message struct {
	From        string
	To          []string
	Cc          []string
	Bcc         []string // envelope-only; never written to wire headers
	ReplyTo     string
	Subject     string
	TextBody    string
	HTMLBody    string
	Attachments []Attachment
	Date        time.Time
	MessageID   string
	InReplyTo   string
	References  string
}

// Envelope returns the normalized sender address and deduplicated list of SMTP
// envelope recipients (To + Cc + Bcc).
func (m *Message) Envelope() (from string, recipients []string, err error) {
	fromAddr, err := parseSingleAddress(m.From)
	if err != nil {
		return "", nil, fmt.Errorf("mail: invalid From address: %w", err)
	}
	seen := make(map[string]struct{})
	addList := func(field string, list []string) error {
		for _, raw := range list {
			addrs, err := parseAddressList(raw)
			if err != nil {
				return fmt.Errorf("mail: invalid %s address %q: %w", field, raw, err)
			}
			for _, a := range addrs {
				low := strings.ToLower(a.Address)
				if _, dup := seen[low]; !dup {
					seen[low] = struct{}{}
					recipients = append(recipients, a.Address)
				}
			}
		}
		return nil
	}
	if err := addList("To", m.To); err != nil {
		return "", nil, err
	}
	if err := addList("Cc", m.Cc); err != nil {
		return "", nil, err
	}
	if err := addList("Bcc", m.Bcc); err != nil {
		return "", nil, err
	}
	if len(recipients) == 0 {
		return "", nil, errors.New("mail: at least one recipient (To, Cc, or Bcc) is required")
	}
	return fromAddr.Address, recipients, nil
}

// Build serializes m into a CRLF-canonicalized RFC 5322 + MIME message.
// Bcc addresses are intentionally omitted from the serialized headers.
func (m *Message) Build() ([]byte, error) {
	fromAddr, err := parseSingleAddress(m.From)
	if err != nil {
		return nil, fmt.Errorf("mail: invalid From address: %w", err)
	}
	toAddrs, err := collectAddresses("To", m.To)
	if err != nil {
		return nil, err
	}
	ccAddrs, err := collectAddresses("Cc", m.Cc)
	if err != nil {
		return nil, err
	}
	if len(toAddrs) == 0 && len(ccAddrs) == 0 && len(m.Bcc) == 0 {
		return nil, errors.New("mail: at least one recipient is required")
	}

	if err := checkNoCRLF("Subject", m.Subject); err != nil {
		return nil, err
	}
	if err := checkNoCRLF("Reply-To", m.ReplyTo); err != nil {
		return nil, err
	}
	if err := checkNoCRLF("In-Reply-To", m.InReplyTo); err != nil {
		return nil, err
	}
	if err := checkNoCRLF("References", m.References); err != nil {
		return nil, err
	}

	date := m.Date
	if date.IsZero() {
		date = time.Now().UTC()
	}
	msgID := strings.TrimSpace(m.MessageID)
	if msgID == "" {
		msgID, err = generateMessageID(fromAddr.Address)
		if err != nil {
			return nil, err
		}
	} else if err := checkNoCRLF("Message-ID", msgID); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", fromAddr.String())
	if len(toAddrs) > 0 {
		fmt.Fprintf(&buf, "To: %s\r\n", formatAddresses(toAddrs))
	}
	if len(ccAddrs) > 0 {
		fmt.Fprintf(&buf, "Cc: %s\r\n", formatAddresses(ccAddrs))
	}
	if m.ReplyTo != "" {
		rt, err := parseSingleAddress(m.ReplyTo)
		if err != nil {
			return nil, fmt.Errorf("mail: invalid Reply-To: %w", err)
		}
		fmt.Fprintf(&buf, "Reply-To: %s\r\n", rt.String())
	}
	if m.Subject != "" {
		fmt.Fprintf(&buf, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", m.Subject))
	}
	fmt.Fprintf(&buf, "Date: %s\r\n", date.Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", msgID)
	if m.InReplyTo != "" {
		fmt.Fprintf(&buf, "In-Reply-To: %s\r\n", m.InReplyTo)
	}
	if m.References != "" {
		fmt.Fprintf(&buf, "References: %s\r\n", m.References)
	}
	buf.WriteString("MIME-Version: 1.0\r\n")

	bodyEntity, err := buildBodyEntity(m.TextBody, m.HTMLBody, m.Attachments)
	if err != nil {
		return nil, err
	}
	buf.Write(bodyEntity)
	return buf.Bytes(), nil
}

func buildBodyEntity(textBody, htmlBody string, attachments []Attachment) ([]byte, error) {
	hasText := textBody != "" || (htmlBody == "" && len(attachments) == 0)
	hasHTML := htmlBody != ""

	var contentPart []byte
	var err error
	switch {
	case hasText && hasHTML:
		contentPart, err = buildAlternative(textBody, htmlBody)
	case hasHTML:
		contentPart, err = buildTextPart("text/html; charset=\"utf-8\"", htmlBody)
	default:
		contentPart, err = buildTextPart("text/plain; charset=\"utf-8\"", textBody)
	}
	if err != nil {
		return nil, err
	}

	if len(attachments) == 0 {
		return contentPart, nil
	}

	boundary, err := randomBoundary("mixed")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	buf.Write(contentPart)
	for _, att := range attachments {
		if err := checkNoCRLF("attachment filename", att.Filename); err != nil {
			return nil, err
		}
		ct := att.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		if err := checkNoCRLF("attachment Content-Type", ct); err != nil {
			return nil, err
		}
		safeName := filepath.Base(att.Filename)
		if safeName == "" || safeName == "." || safeName == "/" {
			safeName = "attachment.bin"
		}
		fmt.Fprintf(&buf, "\r\n--%s\r\n", boundary)
		fmt.Fprintf(&buf, "Content-Type: %s\r\n", mime.FormatMediaType(ct, map[string]string{"name": safeName}))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&buf, "Content-Disposition: %s\r\n\r\n", mime.FormatMediaType("attachment", map[string]string{"filename": safeName}))
		writeBase64Lines(&buf, att.Data)
	}
	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	return buf.Bytes(), nil
}

func buildAlternative(textBody, htmlBody string) ([]byte, error) {
	boundary, err := randomBoundary("alt")
	if err != nil {
		return nil, err
	}
	textPart, err := buildTextPart("text/plain; charset=\"utf-8\"", textBody)
	if err != nil {
		return nil, err
	}
	htmlPart, err := buildTextPart("text/html; charset=\"utf-8\"", htmlBody)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	buf.Write(textPart)
	fmt.Fprintf(&buf, "\r\n--%s\r\n", boundary)
	buf.Write(htmlPart)
	fmt.Fprintf(&buf, "\r\n--%s--\r\n", boundary)
	return buf.Bytes(), nil
}

func buildTextPart(contentType, body string) ([]byte, error) {
	var encoded bytes.Buffer
	w := quotedprintable.NewWriter(&encoded)
	if _, err := w.Write([]byte(normalizeLF(body))); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Content-Type: %s\r\n", contentType)
	buf.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	buf.Write(encoded.Bytes())
	if !bytes.HasSuffix(encoded.Bytes(), []byte("\r\n")) {
		buf.WriteString("\r\n")
	}
	return buf.Bytes(), nil
}

func normalizeLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func writeBase64Lines(w *bytes.Buffer, data []byte) {
	enc := base64.StdEncoding.EncodeToString(data)
	const lineLen = 76
	for i := 0; i < len(enc); i += lineLen {
		end := min(i+lineLen, len(enc))
		w.WriteString(enc[i:end])
		w.WriteString("\r\n")
	}
}

func randomBoundary(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("mail: generate boundary: %w", err)
	}
	return "epost-" + prefix + "-" + hex.EncodeToString(b[:]), nil
}

func generateMessageID(fromEmail string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("mail: generate Message-ID: %w", err)
	}
	domain := "localhost"
	if _, d, ok := strings.Cut(fromEmail, "@"); ok && d != "" {
		domain = d
	}
	return fmt.Sprintf("<%d.%s@%s>", time.Now().UTC().UnixNano(), hex.EncodeToString(b[:]), domain), nil
}

func parseSingleAddress(raw string) (*stdmail.Address, error) {
	if err := checkNoCRLF("address", raw); err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty address")
	}
	return stdmail.ParseAddress(raw)
}

func parseAddressList(raw string) ([]*stdmail.Address, error) {
	if err := checkNoCRLF("address", raw); err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	return stdmail.ParseAddressList(raw)
}

func collectAddresses(field string, list []string) ([]*stdmail.Address, error) {
	var out []*stdmail.Address
	for _, raw := range list {
		addrs, err := parseAddressList(raw)
		if err != nil {
			return nil, fmt.Errorf("mail: invalid %s address %q: %w", field, raw, err)
		}
		out = append(out, addrs...)
	}
	return out, nil
}

func formatAddresses(addrs []*stdmail.Address) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}

func checkNoCRLF(field, value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("mail: %s must not contain CR or LF characters", field)
	}
	return nil
}
