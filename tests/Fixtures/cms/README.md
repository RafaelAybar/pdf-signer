# CMS fixtures

Signatures over `content.bin` for CMS variants that PHP's `openssl_cms_sign()` cannot produce.
Generated once with OpenSSL 3.6.3 (`openssl cms -sign -binary -outform DER -in content.bin ...`), without editing the output:

| File | Extra options |
|---|---|
| `rsa-pss.der` | `-keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:32` (SHA-256) |
| `rsa-pss-sha1-defaults.der` | `-md sha1 -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:20 -keyopt rsa_mgf1_md:sha1` (default parameters, encoded as an empty SEQUENCE) |
| `rsa-keyid.der` | `-keyid` (sid is the subjectKeyIdentifier) |
| `rsa-ber-stream.der` | `-stream` (BER, indefinite lengths) |
| `ed25519.der` | Ed25519 key, `-md sha512` (SHA-512 is the CMS digest for Ed25519, RFC 8419; the signature itself is pure EdDSA) |
| `two-signers.der` | two `-signer`/`-inkey` pairs |
| `sha3-256.der` | RSA key, `-md sha3-256` (digest 2.16.840.1.101.3.4.2.8, signatureAlgorithm rsaEncryption) |
| `ecdsa-sha3-256.der` | P-256 key, `-md sha3-256` (signatureAlgorithm ecdsa-with-SHA3-256, 2.16.840.1.101.3.4.3.10) |

Signers are throwaway self-signed certificates; only signature verification is tested with them.
