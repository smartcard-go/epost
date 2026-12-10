# epost

Pure-Go CLI for sending, signing, encrypting, verifying, and decrypting
**S/MIME 4.0** ([RFC 8551](https://www.rfc-editor.org/rfc/rfc8551)) email using
any SP 800-73-5 **PIV** smart card.

Built on [`smartcard-go/smime`](https://github.com/smartcard-go/smime),
[`smartcard-go/cms`](https://github.com/smartcard-go/cms),
[`smartcard-go/piv`](https://github.com/smartcard-go/piv),
[`smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc), and
[`smartcard-go/clikit`](https://github.com/smartcard-go/clikit). No cgo and no
OpenSSL required.

## Highlights

- **Any PIV smart card**: works with any SP 800-73-5 compliant PIV card, with `-r`/`--reader` multi-reader selection (`epost readers`).
- **PIV slot mapping**:
  - `9C` (Digital Signature): S/MIME signing (automatically fills `--from` from the certificate's email SAN and checks `--from` ↔ certificate binding before sending).
  - `9D` (Key Management) + **all 20 retired slots (`82–95`)**: automatic `RecipientInfo` matching for RSA-OAEP, RSA PKCS#1 v1.5, and ECDH (P-256 / P-384) decryption, plus `--encrypt-to-self`.
  - `9A` (PIV Authentication): optional SMTP mutual TLS (`--mtls`).
- **S/MIME 4.0 + optional RFC 9788 header protection**: detached `multipart/signed`, opaque `application/pkcs7-mime`, AES-256-CBC / AES-128-CBC (`EnvelopedData`), AES-256-GCM / AES-128-GCM (`AuthEnvelopedData`), and `--protect-headers` (`message/rfc822; forwarded="no"`, replacing outer `Subject` with `"..."`).
- **Secure SMTP delivery**: mandatory STARTTLS (port 587, refuses plaintext downgrade) or implicit TLS (port 465), PLAIN/LOGIN auth (secrets never allowed in config files), and `--dry-run`/`--out`.
- **Recipient certificate store**: `~/.config/epost/certs/` (`epost certs import|list|export|remove`) accepts PEM, DER, `.p7c`, and received signed `.eml` messages.

## Quick Start

```bash
# List connected smart card readers
epost readers

# Import a recipient's certificate (from PEM or a signed email)
epost certs import bob.pem received-signed.eml

# Compose, sign with PIV 9C, encrypt with AES-256-GCM + RFC 9788 protected headers, and send
epost send \
  --to bob@example.com \
  --subject "Quarterly report" \
  --body "Signed and encrypted with a PIV card." \
  --sign --encrypt --encrypt-to-self --protect-headers --cipher aes256-gcm \
  --smtp-host smtp.example.com --smtp-user alice@example.com

# Offline / pipe workflows
epost sign < draft.eml > signed.eml
epost verify --roots ca.pem signed.eml
epost encrypt --to bob@example.com --cipher aes256-gcm draft.eml -o secret.eml
epost decrypt --verify --roots ca.pem secret.eml
epost inspect secret.eml
```

(`epost skicka` is kept as an alias for `epost send`.)

## Configuration

Non-secret defaults and named account profiles can live in
`~/.config/epost/config.yaml` (or `.toml` / `.json`). Secrets (`pin`,
`smtp_password`, `password`, etc.) are rejected if placed in a config file —
supply them via interactive prompt or `EPOST_PIN` / `PIV_PIN` /
`EPOST_SMTP_PASSWORD`.

```yaml
default_account: work
accounts:
  work:
    from: Alice <alice@example.com>
    smtp_host: smtp.example.com
    smtp_port: 587
    smtp_user: alice@example.com
    tls: starttls
    sign: true
    encrypt_to_self: true
    cipher: aes256-gcm
```

Inspect resolved settings with `epost config show`.
