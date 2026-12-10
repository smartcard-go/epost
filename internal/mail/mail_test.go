package mail_test

import (
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/epost/internal/mail"
)

func TestMessageBuildAndEnvelope(t *testing.T) {
	msg := &mail.Message{
		From:     "Alice <alice@example.com>",
		To:       []string{"Bob <bob@example.com>"},
		Cc:       []string{"carol@example.com"},
		Bcc:      []string{"secret-bcc@example.com", "bob@example.com"}, // duplicate bob should be deduplicated
		Subject:  "Kvartalsrapport — Q4",
		TextBody: "Hello Bob,\nHere is the plain version.",
		HTMLBody: "<p>Hello <b>Bob</b></p>",
		Attachments: []mail.Attachment{{
			Filename:    "report.txt",
			ContentType: "text/plain",
			Data:        []byte("attached bytes"),
		}},
		Date: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
	}

	from, rcpts, err := msg.Envelope()
	if err != nil {
		t.Fatalf("Envelope: %v", err)
	}
	if from != "alice@example.com" {
		t.Fatalf("from = %q, want alice@example.com", from)
	}
	if len(rcpts) != 3 {
		t.Fatalf("len(rcpts) = %d (%v), want 3 deduplicated recipients", len(rcpts), rcpts)
	}

	raw, err := msg.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "secret-bcc@example.com") {
		t.Fatalf("Bcc address leaked into wire headers")
	}
	if !strings.Contains(text, "multipart/mixed") || !strings.Contains(text, "multipart/alternative") {
		t.Fatalf("expected multipart/mixed and multipart/alternative in message:\n%s", text)
	}
	if !strings.Contains(text, "filename=report.txt") {
		t.Fatalf("missing attachment filename in message:\n%s", text)
	}
	if !strings.Contains(text, "=?utf-8?q?") {
		t.Fatalf("expected RFC 2047 Q-encoded non-ASCII Subject in message:\n%s", text)
	}
}

func TestMessageRejectsCRLFHeaderInjection(t *testing.T) {
	msg := &mail.Message{
		From:    "alice@example.com",
		To:      []string{"bob@example.com"},
		Subject: "Hello\r\nBcc: attacker@evil.example",
	}
	if _, err := msg.Build(); err == nil {
		t.Fatalf("expected CRLF injection in Subject to fail")
	}
}
