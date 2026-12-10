package smtpclient_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/epost/internal/smtpclient"
)

type capturedMail struct {
	From       string
	Recipients []string
	Data       string
	AuthUser   string
	ClientCN   string
}

type testSMTPServer struct {
	addr         string
	ln           net.Listener
	tlsCfg       *tls.Config
	implicitTLS  bool
	allowStartLS bool
	requireAuth  bool
	wantUser     string
	wantPass     string

	mu       sync.Mutex
	received []capturedMail
}

func startTestSMTPServer(t *testing.T, implicitTLS, allowStartTLS, requireAuth bool, tlsCfg *tls.Config) *testSMTPServer {
	t.Helper()
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	s := &testSMTPServer{
		addr:         ln.Addr().String(),
		ln:           ln,
		tlsCfg:       tlsCfg,
		implicitTLS:  implicitTLS,
		allowStartLS: allowStartTLS,
		requireAuth:  requireAuth,
		wantUser:     "alice@example.com",
		wantPass:     "s3cr3t",
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testSMTPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *testSMTPServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 localhost ESMTP test")
	var msg capturedMail
	inTLS := s.implicitTLS

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO "), strings.HasPrefix(upper, "HELO "):
			writeLine("250-localhost")
			if s.allowStartLS && !inTLS {
				writeLine("250-STARTTLS")
			}
			if s.requireAuth {
				writeLine("250-AUTH PLAIN")
			}
			writeLine("250 OK")

		case upper == "STARTTLS":
			if !s.allowStartLS {
				writeLine("502 not supported")
				continue
			}
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			inTLS = true

		case strings.HasPrefix(upper, "AUTH PLAIN "):
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN "):]))
			if err != nil {
				writeLine("535 invalid base64")
				continue
			}
			parts := strings.Split(string(raw), "\x00")
			if len(parts) != 3 || parts[1] != s.wantUser || parts[2] != s.wantPass {
				writeLine("535 auth failed")
				continue
			}
			msg.AuthUser = parts[1]
			writeLine("235 Authenticated")

		case strings.HasPrefix(upper, "MAIL FROM:"):
			msg.From = strings.Trim(strings.TrimSpace(line[len("MAIL FROM:"):]), "<>")
			writeLine("250 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			msg.Recipients = append(msg.Recipients, strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>"))
			writeLine("250 OK")

		case upper == "DATA":
			writeLine("354 Start mail input")
			var body strings.Builder
			for {
				dline, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dline == ".\r\n" || dline == ".\n" {
					break
				}
				body.WriteString(dline)
			}
			msg.Data = body.String()
			if tc, ok := conn.(*tls.Conn); ok {
				state := tc.ConnectionState()
				if len(state.PeerCertificates) > 0 {
					msg.ClientCN = state.PeerCertificates[0].Subject.CommonName
				}
			}
			s.mu.Lock()
			s.received = append(s.received, msg)
			s.mu.Unlock()
			writeLine("250 Queued")

		case upper == "QUIT":
			writeLine("221 Bye")
			return

		default:
			writeLine("250 OK")
		}
	}
}

func makeTLSFixtures(t *testing.T) (serverTLS *tls.Config, clientCert tls.Certificate, roots *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test SMTP CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	roots = x509.NewCertPool()
	roots.AddCert(caCert)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "Alice PIV 9A"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)

	serverTLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}},
		ClientCAs:    roots,
		ClientAuth:   tls.VerifyClientCertIfGiven,
	}
	clientCert = tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}
	return serverTLS, clientCert, roots
}

func TestSendStartTLSImplicitAndMTLS(t *testing.T) {
	srvTLS, cliCert, roots := makeTLSFixtures(t)
	ctx := context.Background()
	env := smtpclient.Envelope{From: "alice@example.com", Recipients: []string{"bob@example.com"}}
	msg := []byte("From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nHello\r\n")

	t.Run("STARTTLS with AUTH PLAIN and mTLS", func(t *testing.T) {
		srv := startTestSMTPServer(t, false, true, true, srvTLS)
		host, portStr, _ := net.SplitHostPort(srv.addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		err := smtpclient.Send(ctx, smtpclient.Config{
			Host:               host,
			Port:               port,
			TLSMode:            smtpclient.TLSStartTLS,
			Username:           "alice@example.com",
			Password:           []byte("s3cr3t"),
			RootCAs:            roots,
			ClientCertificates: []tls.Certificate{cliCert},
		}, env, msg)
		if err != nil {
			t.Fatalf("Send(STARTTLS): %v", err)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.received) != 1 || srv.received[0].ClientCN != "Alice PIV 9A" || srv.received[0].AuthUser != "alice@example.com" {
			t.Fatalf("unexpected captured mail: %+v", srv.received)
		}
	})

	t.Run("STARTTLS refuses plaintext downgrade", func(t *testing.T) {
		srv := startTestSMTPServer(t, false, false, false, srvTLS)
		host, portStr, _ := net.SplitHostPort(srv.addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		err := smtpclient.Send(ctx, smtpclient.Config{
			Host:    host,
			Port:    port,
			TLSMode: smtpclient.TLSStartTLS,
			RootCAs: roots,
		}, env, msg)
		if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("expected STARTTLS downgrade refusal, got %v", err)
		}
	})

	t.Run("Implicit TLS", func(t *testing.T) {
		srv := startTestSMTPServer(t, true, false, false, srvTLS)
		host, portStr, _ := net.SplitHostPort(srv.addr)
		var port int
		_, _ = fmt.Sscanf(portStr, "%d", &port)

		err := smtpclient.Send(ctx, smtpclient.Config{
			Host:    host,
			Port:    port,
			TLSMode: smtpclient.TLSImplicit,
			RootCAs: roots,
		}, env, msg)
		if err != nil {
			t.Fatalf("Send(Implicit): %v", err)
		}
	})
}
