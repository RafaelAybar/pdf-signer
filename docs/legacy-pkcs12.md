# Older `.pfx` files (RC2-40 / 3DES)

OpenSSL 3 and later disable some encryption algorithms used by older PKCS#12 exports, such as RC2-40. By default the signer uses only PHP's native PKCS#12 reader and respects the process's OpenSSL provider configuration. Applications that deliberately permit legacy imports can use `Signer::signer(allowLegacyPkcs12: true)` instead of `Signer::signer()`, or pass `--allow-legacy-pkcs12` to `bin/signer-sign`. Only a native unsupported-cipher failure can trigger the fallback, never a MAC/password failure. No external executable or global provider configuration is needed.

Applications that read or store the certificate before signing can apply the same policy with `Signer::pkcs12()`:

```php
$reader = Signer::pkcs12(allowLegacyPkcs12: true);
$bundle = $reader->read($pfx, $password);         // ['cert' => ..., 'pkey' => ..., 'extracerts' => [...]]
$modernPfx = $reader->normalize($pfx, $password); // natively readable, same password and chain
```

`extracerts` is always present: it is an empty list when the archive has no chain.

`normalize()` returns a natively readable archive unchanged. It re-exports an accepted legacy archive with PHP's OpenSSL defaults, keeping the certificate, the private key and the chain, so later reads need neither the compatibility path nor the OpenSSL legacy provider. Both methods throw `InvalidCertificateException` when the archive cannot be read.

`InvalidCertificateException::reason()` tells why, as an `InvalidCertificateReason`, so callers do not have to parse OpenSSL messages:

| Reason | Meaning |
|---|---|
| `WrongPassword` | The MAC does not match, or the password does not decrypt the archive. |
| `LegacyPkcs12Disabled` | Legacy cipher and `allowLegacyPkcs12` is off. |
| `UnsupportedLegacyPkcs12` | Legacy cipher outside the supported profile (for example a password over 31 bytes or an archive without a MAC). |
| `MissingCertificateOrKey` | The archive does not hold both a certificate and its private key. |
| `Unreadable` | Not a PKCS#12 archive, or the file cannot be read. |
| `ExportFailed` | `normalize()` could not re-export the archive. |

Signing also reports `InvalidCertificate` (unparsable certificate) and `Expired`. Exceptions created without a reason report `Unknown`.

Whether an archive is natively readable depends on the OpenSSL configuration of the current process. If that configuration enables the legacy provider, `normalize()` returns an RC2-40 archive unchanged, and a server without the provider still cannot read it natively.

The opt-in path is restricted to authenticated PKCS#12 archives with SHA-1/SHA-2 MACs, SHA-1 PBE with RC2-40/128 or two-/three-key 3DES, a single shrouded PKCS#8 private key and X.509 certificate bags. It accepts at most 256 KiB, eight safe contents, 32 bags, and a total budget of 1,000,000 KDF hash rounds shared by the MAC, keys and IVs; nested bags and other algorithms are not supported. ASCII passwords up to 31 bytes without NUL are supported due to phpseclib's current PKCS#12 KDF limitations. These limits apply only to the additional compatibility decoder, not to native OpenSSL processing. Applications accepting untrusted credentials should also enforce their own request/worker resource limits.

Prefer modern encryption for new exports. For archives outside this profile or deployments that require native-only import, re-export using OpenSSL 3 or later. The following Bash example uses an encrypted intermediate and removes it even if conversion fails:

Use an OpenSSL 3 or later executable for both commands (not LibreSSL). If needed, set `OPENSSL_BIN` to its absolute path before running this Bash example; on macOS with Homebrew, use `export OPENSSL_BIN="$(brew --prefix openssl@3)/bin/openssl"` if OpenSSL 3 is installed.

```bash
(
  set -eu
  openssl_bin="${OPENSSL_BIN:-openssl}"
  if ! "$openssl_bin" version | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9]+)\.'; then
    echo "OpenSSL 3 or later is required; set OPENSSL_BIN to its executable." >&2
    exit 1
  fi
  umask 077
  pem=$(mktemp)
  trap 'rm -f "$pem"' EXIT
  trap 'exit 1' HUP INT TERM
  "$openssl_bin" pkcs12 -legacy -in old.pfx -out "$pem"
  "$openssl_bin" pkcs12 -export -in "$pem" -out new.pfx -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256
)
```

Use strong passphrases when prompted. No global OpenSSL provider configuration change is needed.
