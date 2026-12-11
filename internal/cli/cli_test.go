package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/epost/internal/cli"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  string
	serial int64
}

func newTestPKI(t *testing.T, dir string) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "epost Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEMPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPEMPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: caCert, caKey: caKey, caPEM: caPEMPath, serial: 10}
}

func (p *testPKI) issue(t *testing.T, cn, email string, key crypto.Signer, ku x509.KeyUsage, ekus ...x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(p.serial),
		Subject:        pkix.Name{CommonName: cn},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       ku,
		ExtKeyUsage:    ekus,
		SubjectKeyId:   []byte{byte(p.serial), 0x11, 0x22, 0x33},
		IPAddresses:    []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:       []string{"localhost"},
	}
	if email != "" {
		tmpl.EmailAddresses = []string{email}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, key.Public(), p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type e2eSMTPServer struct {
	host     string
	port     int
	mu       sync.Mutex
	messages []string
	clientCN string
}

func startE2ESMTP(t *testing.T, pki *testPKI) *e2eSMTPServer {
	t.Helper()
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvCert := pki.issue(t, "localhost", "", srvKey, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageServerAuth)
	roots := x509.NewCertPool()
	roots.AddCert(pki.caCert)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvCert.Raw}, PrivateKey: srvKey}},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	s := &e2eSMTPServer{host: host, port: port}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				write := func(line string) { _, _ = rw.WriteString(line + "\r\n"); _ = rw.Flush() }
				write("220 localhost ESMTP")
				inTLS := false
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					up := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(up, "EHLO "):
						write("250-localhost")
						if !inTLS {
							write("250-STARTTLS")
						}
						write("250 OK")
					case up == "STARTTLS":
						write("220 Ready")
						tc := tls.Server(c, tlsCfg)
						if err := tc.Handshake(); err != nil {
							return
						}
						c = tc
						rw = bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
						inTLS = true
					case strings.HasPrefix(up, "MAIL FROM:"), strings.HasPrefix(up, "RCPT TO:"):
						write("250 OK")
					case up == "DATA":
						write("354 Go ahead")
						var body strings.Builder
						for {
							dl, err := rw.ReadString('\n')
							if err != nil {
								return
							}
							if dl == ".\r\n" || dl == ".\n" {
								break
							}
							body.WriteString(dl)
						}
						s.mu.Lock()
						s.messages = append(s.messages, body.String())
						if tc, ok := c.(*tls.Conn); ok && len(tc.ConnectionState().PeerCertificates) > 0 {
							s.clientCN = tc.ConnectionState().PeerCertificates[0].Subject.CommonName
						}
						s.mu.Unlock()
						write("250 Queued")
					case up == "QUIT":
						write("221 Bye")
						return
					default:
						write("250 OK")
					}
				}
			}(conn)
		}
	}()
	return s
}

func runCLIWithTerminal(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp()
	app.In = strings.NewReader(stdin)
	app.Out = &outBuf
	app.Err = &errBuf
	app.Prompter.AskSecret = func(string) ([]byte, error) { return []byte("123456"), nil }
	err = app.Run(context.Background(), args)
	return outBuf.String(), errBuf.String(), err
}

func TestEndToEndPIVSendVerifyDecryptAndRetiredSlot(t *testing.T) {
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	t.Setenv("EPOST_PIN", "123456")

	pki := newTestPKI(t, dir)
	smtpSrv := startE2ESMTP(t, pki)

	// Provision two generic SP 800-73-5 PIV cards on two virtual PC/SC readers.
	svc := pcsctest.Use(t)

	// Alice's PIV card: 9A (P-256 mTLS), 9C (P-256 Sign), 9D (RSA-2048 Encrypt-to-self).
	aliceCard := pivtest.NewCard()
	aliceCard.SetPIN("123456", 3)
	alice9AKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alice9ACert := pki.issue(t, "Alice PIV 9A", "alice@example.com", alice9AKey, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageClientAuth)
	alice9CKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alice9CCert := pki.issue(t, "Alice", "alice@example.com", alice9CKey, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageEmailProtection)
	alice9DKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	alice9DCert := pki.issue(t, "Alice Enc", "alice@example.com", alice9DKey, x509.KeyUsageKeyEncipherment, x509.ExtKeyUsageEmailProtection)
	aliceCard.SetKey(piv.SlotAuthentication, alice9AKey)
	aliceCard.SetCertificate(piv.SlotAuthentication, alice9ACert)
	aliceCard.SetKey(piv.SlotSignature, alice9CKey)
	aliceCard.SetCertificate(piv.SlotSignature, alice9CCert)
	aliceCard.SetKey(piv.SlotKeyManagement, alice9DKey)
	aliceCard.SetCertificate(piv.SlotKeyManagement, alice9DCert)

	// Bob's PIV card: 9D (P-256 Encrypt), Retired 82 (P-384 Retired Encrypt).
	bobCard := pivtest.NewCard()
	bobCard.SetPIN("123456", 3)
	bob9DKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bob9DCert := pki.issue(t, "Bob", "bob@example.com", bob9DKey, x509.KeyUsageKeyAgreement, x509.ExtKeyUsageEmailProtection)
	retired82, _ := piv.RetiredSlot(1) // 0x82
	bob82Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	bob82Cert := pki.issue(t, "Bob Retired 82", "bob-old@example.com", bob82Key, x509.KeyUsageKeyAgreement, x509.ExtKeyUsageEmailProtection)
	bobCard.SetKey(piv.SlotKeyManagement, bob9DKey)
	bobCard.SetCertificate(piv.SlotKeyManagement, bob9DCert)
	bobCard.SetKey(retired82, bob82Key)
	bobCard.SetCertificate(retired82, bob82Cert)

	svc.AddReader("Generic PIV Reader (Alice)", &pcsctest.Card{Respond: aliceCard.Respond})
	svc.AddReader("Generic PIV Reader (Bob)", &pcsctest.Card{Respond: bobCard.Respond})

	// 1. `epost readers` sees both PIV cards.
	out, _, err := runCLIWithTerminal(t, "", "readers")
	if err != nil {
		t.Fatalf("readers: %v", err)
	}
	if !strings.Contains(out, "Generic PIV Reader (Alice)") || !strings.Contains(out, "Generic PIV Reader (Bob)") || !strings.Contains(out, "PIV card") {
		t.Fatalf("expected 2 PIV readers in output, got:\n%s", out)
	}

	// 2. Omitting --reader with 2 PIV cards returns a clear selection error.
	if _, _, err := runCLIWithTerminal(t, "From: alice@example.com\r\n\r\nhi\r\n", "sign"); err == nil || !strings.Contains(err.Error(), "--reader") {
		t.Fatalf("expected multi-reader disambiguation error, got %v", err)
	}

	// 3. Import Bob's 9D cert into the local cert store via `epost certs import`.
	bobCertFile := filepath.Join(dir, "bob.pem")
	if err := os.WriteFile(bobCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bob9DCert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLIWithTerminal(t, "", "--certs-dir", certsDir, "certs", "import", bobCertFile); err != nil {
		t.Fatalf("certs import: %v", err)
	}

	// 4. `epost skicka` (alias for `send`) as Alice:
	//    --sign (auto-fills From from 9C!), --encrypt (auto-resolves Bob from certstore!),
	//    --encrypt-to-self (Alice's 9D RSA!), --protect-headers (RFC 9788!),
	//    --cipher aes256-gcm, --mtls (Alice's 9A!) over local STARTTLS SMTP!
	sendOut, _, err := runCLIWithTerminal(t, "",
		"--certs-dir", certsDir,
		"--reader", "Alice",
		"skicka",
		"--to", "bob@example.com",
		"--subject", "Project Apollo Launch",
		"--body", "Signed with 9C, encrypted with AES-256-GCM, sent with 9A mTLS.",
		"--sign",
		"--encrypt",
		"--encrypt-to-self",
		"--protect-headers",
		"--cipher", "aes256-gcm",
		"--smtp-host", smtpSrv.host,
		"--smtp-port", strconv.Itoa(smtpSrv.port),
		"--tls", "starttls",
		"--mtls",
		"--ca-cert", pki.caPEM,
	)
	if err != nil {
		t.Fatalf("epost skicka: %v", err)
	}
	for _, want := range []string{"sent", "alice@example.com", "yes (S/MIME)", "aes256-gcm", "RFC 9788"} {
		if !strings.Contains(sendOut, want) {
			t.Fatalf("send output missing %q:\n%s", want, sendOut)
		}
	}

	smtpSrv.mu.Lock()
	if len(smtpSrv.messages) != 1 {
		smtpSrv.mu.Unlock()
		t.Fatalf("expected 1 SMTP message delivered, got %d", len(smtpSrv.messages))
	}
	wireMsg := smtpSrv.messages[0]
	clientCN := smtpSrv.clientCN
	smtpSrv.mu.Unlock()

	if clientCN != "Alice PIV 9A" {
		t.Fatalf("SMTP mTLS peer CN = %q, want Alice PIV 9A", clientCN)
	}
	if strings.Contains(wireMsg, "Project Apollo Launch") {
		t.Fatalf("RFC 9788 protected Subject leaked in wire SMTP message")
	}

	// 5. Inspect the encrypted wire message.
	inspOut, _, err := runCLIWithTerminal(t, wireMsg, "inspect")
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	for _, want := range []string{"auth-enveloped", "aes256-gcm", "Recipient 1", "Recipient 2"} {
		if !strings.Contains(inspOut, want) {
			t.Fatalf("inspect output missing %q:\n%s", want, inspOut)
		}
	}

	// 6. Bob decrypts & verifies using PIV slot 9D (P-256 ECDH).
	bobDec, _, err := runCLIWithTerminal(t, wireMsg, "--reader", "Bob", "decrypt", "--verify", "--roots", pki.caPEM)
	if err != nil {
		t.Fatalf("Bob decrypt --verify: %v", err)
	}
	if !strings.Contains(bobDec, "Subject: Project Apollo Launch") || !strings.Contains(bobDec, "Signed with 9C") {
		t.Fatalf("Bob decrypted message missing protected Subject or body:\n%s", bobDec)
	}

	// 7. Alice ALSO decrypts her own --encrypt-to-self copy using PIV slot 9D (RSA-OAEP).
	aliceDec, _, err := runCLIWithTerminal(t, wireMsg, "--reader", "Alice", "decrypt", "--verify", "--roots", pki.caPEM)
	if err != nil {
		t.Fatalf("Alice decrypt --verify: %v", err)
	}
	if !strings.Contains(aliceDec, "Subject: Project Apollo Launch") {
		t.Fatalf("Alice decrypted message missing Subject:\n%s", aliceDec)
	}

	// 8. Retired slot 82 auto-matching: encrypt for bob-old@example.com (P-384 in slot 82)
	//    and verify Bob decrypts WITHOUT specifying --slot!
	bob82File := filepath.Join(dir, "bob82.pem")
	if err := os.WriteFile(bob82File, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bob82Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	draft := "From: alice@example.com\r\nTo: bob-old@example.com\r\nSubject: Archived\r\n\r\nEncrypted to retired key 82.\r\n"
	encRetired, _, err := runCLIWithTerminal(t, draft, "encrypt", "--recipient-cert", bob82File, "--cipher", "aes256-cbc")
	if err != nil {
		t.Fatalf("encrypt for retired slot 82: %v", err)
	}
	decRetired, _, err := runCLIWithTerminal(t, encRetired, "--reader", "Bob", "decrypt")
	if err != nil {
		t.Fatalf("Bob decrypt retired slot 82: %v", err)
	}
	if !strings.Contains(decRetired, "Encrypted to retired key 82.") {
		t.Fatalf("retired slot 82 decrypted body mismatch:\n%s", decRetired)
	}

	// 9. Verify offline `epost sign` -> `epost verify` and `certs import` from signed .eml.
	signedEML, _, err := runCLIWithTerminal(t, draft, "--reader", "Alice", "sign")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	verOut, _, err := runCLIWithTerminal(t, signedEML, "verify", "--roots", pki.caPEM)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.Contains(verOut, "valid") || !strings.Contains(verOut, "alice@example.com") {
		t.Fatalf("unexpected verify output:\n%s", verOut)
	}
	if _, _, err := runCLIWithTerminal(t, signedEML, "--certs-dir", certsDir, "certs", "import", "-"); err != nil {
		t.Fatalf("certs import from signed .eml: %v", err)
	}
}

func TestConfigProfilesSecretRejectionCompletionsAndMissingArgHelp(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid multi-account YAML config.
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := `default_account: work
accounts:
  work:
    from: alice@work.example
    smtp_host: smtp.work.example
    smtp_port: 465
    tls: implicit
    cipher: aes256-gcm
    sign: true
  personal:
    from: alice@home.example
    smtp_host: smtp.home.example
    smtp_port: 587
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLIWithTerminal(t, "", "--config", cfgPath, "--account", "personal", "config", "show")
	if err != nil {
		t.Fatalf("config show: %v", err)
	}
	for _, want := range []string{"personal", "alice@home.example", "smtp.home.example:587"} {
		if !strings.Contains(out, want) {
			t.Fatalf("config show output missing %q:\n%s", want, out)
		}
	}

	// 2. Reject secret keys in config file (both top-level and nested inside account!).
	badCfgPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCfgPath, []byte("accounts:\n  work:\n    smtp_password: secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLIWithTerminal(t, "", "--config", badCfgPath, "config", "show"); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected secret-key rejection for nested smtp_password, got %v", err)
	}

	// 3. Missing-arg help menu: `epost certs export` with 0 args renders help cleanly.
	_, errOut, err := runCLIWithTerminal(t, "", "certs", "export")
	if !errors.Is(err, cobrax.ErrHelpShown) {
		t.Fatalf("expected cobrax.ErrHelpShown on missing arg, got %v (stderr=%q)", err, errOut)
	}

	// 4. Shell completions: ciphers, retired decrypt slots, config file extensions, and no-file on zero-arg commands.
	compOut, _, err := runCLIWithTerminal(t, "", "__complete", "send", "--cipher", "")
	if err != nil {
		t.Fatalf("__complete send --cipher: %v", err)
	}
	if !strings.Contains(compOut, "aes256-gcm") || !strings.Contains(compOut, "aes256-cbc") {
		t.Fatalf("expected cipher completions, got:\n%s", compOut)
	}

	decSlotComp, _, err := runCLIWithTerminal(t, "", "__complete", "decrypt", "--slot", "")
	if err != nil {
		t.Fatalf("__complete decrypt --slot: %v", err)
	}
	if !strings.Contains(decSlotComp, "9d\t") || !strings.Contains(decSlotComp, "95\t") {
		t.Fatalf("expected decrypt slot completions 9d..95, got:\n%s", decSlotComp)
	}

	cfgComp, _, err := runCLIWithTerminal(t, "", "__complete", "--config", "")
	if err != nil {
		t.Fatalf("__complete --config: %v", err)
	}
	if !strings.Contains(cfgComp, "yaml") || !strings.Contains(cfgComp, "toml") {
		t.Fatalf("expected config file extension completions, got:\n%s", cfgComp)
	}

	readersComp, _, err := runCLIWithTerminal(t, "", "__complete", "readers", "")
	if err != nil {
		t.Fatalf("__complete readers: %v", err)
	}
	if !strings.Contains(readersComp, ":4") {
		t.Fatalf("expected ShellCompDirectiveNoFileComp (:4) for zero-arg command readers, got:\n%s", readersComp)
	}
}
