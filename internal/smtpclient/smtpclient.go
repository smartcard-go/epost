// Package smtpclient sends RFC 5322 messages over SMTP with implicit TLS (465),
// mandatory STARTTLS (587), optional PIV mutual TLS, and PLAIN/LOGIN auth.
package smtpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// TLSMode selects the transport security policy for SMTP connections.
type TLSMode string

const (
	// TLSStartTLS connects on plaintext (typically port 587) and REQUIRES
	// STARTTLS before authentication or message transmission. Plaintext
	// downgrade is refused.
	TLSStartTLS TLSMode = "starttls"

	// TLSImplicit wraps the TCP connection in TLS immediately (SMTPS, port 465).
	TLSImplicit TLSMode = "implicit"

	// TLSNone sends without TLS (explicit opt-in for trusted local relays only).
	TLSNone TLSMode = "none"
)

// ParseTLSMode parses a TLS mode string (empty defaults to TLSStartTLS).
func ParseTLSMode(s string) (TLSMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "starttls":
		return TLSStartTLS, nil
	case "implicit", "tls", "smtps":
		return TLSImplicit, nil
	case "none", "plain":
		return TLSNone, nil
	default:
		return "", fmt.Errorf("smtp: unknown TLS mode %q (want starttls, implicit, or none)", s)
	}
}

// Config configures an SMTP delivery.
type Config struct {
	Host               string
	Port               int
	TLSMode            TLSMode
	Username           string
	Password           []byte // zeroed by Send if non-nil? Caller retains ownership and should clear(Password).
	ClientCertificates []tls.Certificate
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
	HelloHost          string
	Timeout            time.Duration
}

// Envelope specifies the SMTP MAIL FROM and RCPT TO addresses.
type Envelope struct {
	From       string
	Recipients []string
}

// Send connects to the SMTP server described by cfg and delivers rawMsg.
func Send(ctx context.Context, cfg Config, env Envelope, rawMsg []byte) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("smtp: host is required")
	}
	if strings.TrimSpace(env.From) == "" {
		return errors.New("smtp: envelope From is required")
	}
	if len(env.Recipients) == 0 {
		return errors.New("smtp: at least one envelope recipient is required")
	}
	mode := cfg.TLSMode
	if mode == "" {
		mode = TLSStartTLS
	}
	port := cfg.Port
	if port == 0 {
		switch mode {
		case TLSImplicit:
			port = 465
		case TLSNone:
			port = 25
		default:
			port = 587
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		ServerName:         cfg.Host,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            cfg.RootCAs,
		Certificates:       cfg.ClientCertificates,
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // explicit user opt-in via --insecure-skip-verify
	}

	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if mode == TLSImplicit {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp: connect %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("smtp: handshake %s: %w", addr, err)
	}
	defer func() { _ = client.Close() }()

	if cfg.HelloHost != "" {
		if err := client.Hello(cfg.HelloHost); err != nil {
			return fmt.Errorf("smtp: EHLO: %w", err)
		}
	}

	if mode == TLSStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp: server %s does not advertise STARTTLS (refusing plaintext downgrade; use --tls=none to opt in)", addr)
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp: STARTTLS: %w", err)
		}
	}

	if cfg.Username != "" {
		if mode == TLSNone && !isLoopbackHost(cfg.Host) {
			return errors.New("smtp: refusing password authentication over unencrypted non-loopback connection")
		}
		auth, err := selectAuth(client, cfg.Host, cfg.Username, string(cfg.Password))
		if err != nil {
			return err
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp: auth: %w", err)
		}
	}

	if err := client.Mail(env.From); err != nil {
		return fmt.Errorf("smtp: MAIL FROM <%s>: %w", env.From, err)
	}
	for _, rcpt := range env.Recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp: RCPT TO <%s>: %w", rcpt, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp: DATA: %w", err)
	}
	if _, err := w.Write(rawMsg); err != nil {
		_ = w.Close()
		return fmt.Errorf("smtp: write message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp: finish DATA: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp: QUIT: %w", err)
	}
	return nil
}

func selectAuth(client *smtp.Client, host, username, password string) (smtp.Auth, error) {
	ok, mechs := client.Extension("AUTH")
	if !ok {
		return nil, errors.New("smtp: server does not advertise AUTH")
	}
	upper := strings.ToUpper(mechs)
	switch {
	case strings.Contains(upper, "PLAIN"):
		return smtp.PlainAuth("", username, password, host), nil
	case strings.Contains(upper, "LOGIN"):
		return loginAuth{username: username, password: password}, nil
	default:
		return nil, fmt.Errorf("smtp: no supported AUTH mechanism in %q (want PLAIN or LOGIN)", mechs)
	}
}

type loginAuth struct {
	username string
	password string
}

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	switch {
	case strings.Contains(prompt, "username"):
		return []byte(a.username), nil
	case strings.Contains(prompt, "password"):
		return []byte(a.password), nil
	default:
		return nil, fmt.Errorf("smtp: unexpected LOGIN challenge %q", string(fromServer))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
