# Signer PHP (`signerphp/pdf-signer`)

[![Packagist](https://img.shields.io/packagist/v/signerphp/pdf-signer.svg)](https://packagist.org/packages/signerphp/pdf-signer)

PHP library to digitally sign PDFs using A1 certificates (`.pfx/.p12`) with a simple, developer-friendly API.

PDF parsing and incremental serialization live in the sibling package [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core). This package owns signing, timestamps, PAdES, LTV, validation and protection. The public API is `SignerPHP\PdfSigner\Presentation\Signer`.

## What problem it solves

If you need backend PDF signing with cryptographic validity, this library provides a direct flow to:

- apply digital signatures to PDF files
- include signer metadata
- add visible signatures (image)
- apply RFC3161 timestamping (TSA)
- sign the same PDF multiple times (incremental flow)

## Main features

- PKCS#12 (`.pfx/.p12`) digital signature
- Fluent builder API (`Signer::signer()`)
- Invisible signature
- Visible signature with background image (`PNG`/`JPEG`), contain-scaled and centred
- Visible signature with drawn signature image on a configurable sub-area of the bbox
- Visible signature with custom PDF content stream (text, graphics) in the n2 layer
- Automatic default visible appearance (built-in fallback)
- Signature metadata (`name`, `contactInfo`, `reason`, `location`)
- DocMDP certification (levels 1, 2 and 3)
- Brazil policy mode (`br-iti`) signing preset
- PAdES Baseline-B profile mode (SubFilter `ETSI.CAdES.detached`)
- PAdES Baseline-T profile mode (PAdES-B + required timestamp)
- PAdES Baseline-LT profile mode (PAdES-T + embedded DSS/Certs)
- PAdES Baseline-LTA profile mode (PAdES-LT + extra archival timestamp)

See [CMS attributes and profile limitations](docs/pades-cms-profiles.md) for precise coverage and conformance evidence.
- Multiple signatures in the same document
- Optional RFC3161 timestamping
- RFC3161 timestamping with public default TSA when enabled (`withTimestamp()`)
- PDF permission protection (for example, block content copying)
- Validation of existing digital signatures in PDF files
- Remote cloud certificate providers (VIDaaS, IntegraICP, BirdID) via external signing

## Requirements

- PHP `^8.2`
- `ext-openssl`
- `ext-curl`
- recommended: `ext-zlib` and `ext-fileinfo`

## Installation

Install with Composer:

```bash
composer require signerphp/pdf-signer
```

Composer also installs [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core), which provides PDF parsing and incremental serialization.

## Architecture

```
signerphp/pdf-signer
        |
        +-- signerphp/pdf-core     PDF parse, xref, ByteRange, incremental update
        |
        +-- CMS / PAdES / LTV      signature container, timestamp, DSS
        |
        +-- SignatureProvider      private-key operation (local OpenSSL by default)
```

`pdf-core` never depends on `pdf-signer`. Local PKCS#12 signing is the default; CSC/HSM providers are not part of the public API yet.

## Usage

### 1) Basic signature

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->sign();

file_put_contents('/tmp/output-signed.pdf', $signedPdf);
```

By default, the library applies a fallback visible appearance with a styled built-in stamp (internal image + default position) for simpler usage.

If you already have PKCS#12 in memory, use content instead of a file path:

```php
$pkcs12 = file_get_contents('/tmp/certificate.pfx');

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificateContent($pkcs12, 'secret-password')
 ->sign();
```

#### Older `.pfx` files (RC2-40 / 3DES)

OpenSSL 3 and later cannot read some older PKCS#12 exports. The signer stays native-only by default; `Signer::signer(allowLegacyPkcs12: true)` (or `--allow-legacy-pkcs12`) opts in to a bounded in-memory decoder, and `Signer::pkcs12()` reads or normalizes the same archives before signing. See [the legacy PKCS#12 guide](docs/legacy-pkcs12.md) for the limits and re-export instructions.

### External signing lifecycle

Use the prepare/complete lifecycle when a private key is held by another process, HSM, or signing service. Preparation returns the exact CMS signed attributes and their digest together with an opaque, serializable state. The external signer must return a binary RSA PKCS#1 v1.5 signature or DER-encoded ECDSA signature, as indicated by the payload; CMS/PAdES assembly remains inside this library.

```php
use SignerPHP\PdfSigner\Presentation\Signer;

$prepared = Signer::externalSigner()
    ->withPdfContent(file_get_contents('/tmp/input.pdf'))
    ->withCertificate(file_get_contents('/tmp/certificate.pem'))
    ->withPadesBaselineB()
    ->prepare();

// Persist $prepared->state when the external operation is asynchronous.
// Inspect $prepared->payload for the input, encoding and algorithms required.
$rawSignature = $externalSigner->sign(
    $prepared->payload->input(),
    $prepared->payload->inputType,
    $prepared->payload->digestAlgorithm,
    $prepared->payload->signatureAlgorithm,
    $prepared->payload->signatureEncoding,
);

$signedPdf = Signer::externalSigner()->complete(
    $prepared->state,
    $rawSignature,
);
```

`completeBase64()` accepts a base64-encoded raw signature. The prepared state contains the unsigned PDF and public certificate, but never a private key. Store it with the same access controls used for the source document.

#### VIDaaS cloud certificates

The VIDaaS module keeps OAuth, certificate discovery and RAW signing isolated behind provider-neutral remote-signing contracts. The access token authorizes use of the cloud-held private key; certificate discovery returns the public certificate and its remote identifier.

```php
use SignerPHP\PdfSigner\Infrastructure\Native\Service\CurlHttpClient;
use SignerPHP\PdfSigner\Infrastructure\Remote\Vidaas\VidaasAuthorization;
use SignerPHP\PdfSigner\Infrastructure\Remote\Vidaas\VidaasCertificateDiscovery;
use SignerPHP\PdfSigner\Infrastructure\Remote\Vidaas\VidaasClient;
use SignerPHP\PdfSigner\Infrastructure\Remote\Vidaas\VidaasPkce;
use SignerPHP\PdfSigner\Infrastructure\Remote\Vidaas\VidaasSignatureProvider;
use SignerPHP\PdfSigner\Presentation\Signer;

$verifier = VidaasPkce::generateVerifier();
$http = new CurlHttpClient();
$authorization = new VidaasAuthorization($http, $clientId, $clientSecret);
$authorizationUrl = $authorization->authorizationUrl(
    codeChallenge: VidaasPkce::challenge($verifier),
    redirectUri: $callbackUrl,
    state: $state,
);

// After the authorization callback:
$token = $authorization->exchangeAuthorizationCode(
    $authorizationCode,
    $verifier,
    $callbackUrl,
);
$client = new VidaasClient($token->value, $http);
$certificate = (new VidaasCertificateDiscovery($client))->certificates()[0];

$builder = Signer::externalSigner()
    ->withPdfContent($pdf)
    ->withCertificate(
        $certificate->certificate->certificatePem,
        $certificate->certificate->chainPem,
    )
    ->withPadesBaselineB();
$prepared = $builder->prepare();
$signature = (new VidaasSignatureProvider($client))->sign($prepared->payload, $certificate);
$signedPdf = $builder->complete($prepared->state, $signature->bytes);
```

When discovery returns more than one certificate, present their remote identifiers to the user and pass the selected `RemoteCertificate` through the same flow.

For mobile approval, call `startPush()` with the certificate holder's CPF, poll `pollPush()` until its result is approved, then pass its `authorizationToken` to `exchangePushAuthorizationToken()`. A runnable example covering QR Code, push, certificate selection, and PDF signing is available in [`examples/providers/vidaas`](examples/providers/vidaas).

#### IntegraICP cloud certificates

The IntegraICP v3 adapter supports S256 authorization, provider clearances, authorized certificate discovery and RAW signing through the same remote-signing contracts. See [the integration guide](docs/integraicp.md) for a complete example and production requirements.

#### BirdID cloud certificates

The BirdID adapter covers user discovery, OAuth authorization code, OTP password grant, certificate discovery and RAW signing (hexadecimal digest) through the same remote-signing contracts. CMS/PAdES assembly stays in this library — CESS is not required. See [the integration guide](docs/birdid.md).

### 2) Signature with metadata

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureActorDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureMetadataDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$metadata = new SignatureMetadataDto(
   reason: 'Contract approval',
   location: 'Sao Paulo - BR',
   actor: new SignatureActorDto(
     name: 'Maria Silva',
     contactInfo: 'maria@company.com'
   )
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withMetadata($metadata)
 ->sign();
```

### 3) Visible signature with background image

The image is placed in the n0 layer and scaled with contain logic (aspect ratio preserved, centred inside the bbox).

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$appearance = new SignatureAppearanceDto(
 backgroundImagePath: '/tmp/stamp.png',
 rect: [350, 770, 500, 830], // [x1, y1, x2, y2]
 page: 0 // 0-based index
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withAppearance($appearance)
 ->sign();
```

A base64-encoded string is also accepted:

```php
$appearance = new SignatureAppearanceDto(
 backgroundImagePath: base64_encode(file_get_contents('/tmp/stamp.png')),
 rect: [350, 770, 500, 830],
 page: 0
);
```

### 3.1) Visible signature with signer's drawn image

To show the signer's drawn PNG on a specific area of the bbox (e.g. left half), use `signatureImagePath` and `signatureImageFrame`. This places the image as an external XObject in the n2 layer, independently from the n0 background.

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$bboxW = 150; // urx - llx
$bboxH = 60;  // ury - lly

$appearance = new SignatureAppearanceDto(
 backgroundImagePath: null,           // no background stamp
 rect: [350, 770, 500, 830],
 page: 0,
 signatureImagePath: '/tmp/drawn-signature.png',
 signatureImageFrame: [0.0, 0.0, $bboxW / 2, (float) $bboxH], // left half
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withAppearance($appearance)
 ->sign();
```

### 3.2) Visible signature with custom content stream (n2 layer)

To embed arbitrary PDF text or graphics operators in the n2 layer — for example, the signer's name, date and reason — pass a `SignatureAppearanceXObjectDto` with the stream and its resource dictionary.

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceXObjectDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$stream = "BT\n/F1 9 Tf\n0 0 0 rg\n4 44 Td\n(Signed by: Maria Silva) Tj\n0 -12 Td\n(Date: 2026-03-04) Tj\nET\n";

$appearance = new SignatureAppearanceDto(
 backgroundImagePath: '/tmp/stamp.png',
 rect: [350, 770, 500, 830],
 page: 0,
 xObject: new SignatureAppearanceXObjectDto(
     stream: $stream,
     resources: [
         'Font' => [
             'F1' => ['Type' => '/Font', 'Subtype' => '/Type1', 'BaseFont' => '/Helvetica'],
         ],
     ],
 ),
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withAppearance($appearance)
 ->sign();
```

### 4) Disable default appearance (invisible signature)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withoutDefaultAppearance()
 ->sign();
```

### 5) Multiple signatures in the same PDF

Use the signed output as input for the next signature:

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$step1 = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/signer-a.pfx', 'password-a')
 ->sign();

$step2 = Signer::signer()
 ->withPdfContent($step1)
 ->withCertificatePath('/tmp/signer-b.pfx', 'password-b')
 ->sign();

file_put_contents('/tmp/output-multi-signed.pdf', $step2);
```

### 6) Signature with RFC3161 timestamp

To enable timestamping with default configuration, call `withTimestamp()`.
In this case, the library uses a public default TSA (`https://freetsa.org/tsr`).

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withTimestamp()
 ->sign();
```

If you want a custom TSA only for this signing flow, use `withTimestamp(new TimestampOptionsDto(...))`.
The `hashAlgorithm` field accepts `HashAlgorithm` (recommended) or a compatible `string` (`sha256`, `sha384`, `sha512`, `sha224`, `sha1`).

### 6.1) Override the default TSA for this flow

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withDefaultTimestampProfile(new TimestampOptionsDto(
     tsaUrl: 'https://timestamp.your-provider.com',
     hashAlgorithm: 'sha256',
     certReq: true,
     username: null,
     password: null,
     timeoutSeconds: 15
 ))
 ->sign();
```

### 6.2) Disable default timestamping

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withoutTimestamp()
 ->sign();
```

### 6.3) Real TSA test and token generation (RFC3161)

For SaaS/API flows, you can run a real TSA routine (not only endpoint ping) using the timestamp facade:

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$tsa = Signer::timestamp()
 ->withOptions(new TimestampOptionsDto(
     tsaUrl: 'https://freetsa.org/tsr',
     hashAlgorithm: 'sha256',
 ));

$connection = $tsa->testConnection();
if (! $connection->success) {
    throw new RuntimeException('TSA test failed: '.($connection->message ?? 'unknown error'));
}

$tokenHex = $tsa
 ->withContent('probe-content')
 ->requestTokenHex();
```

### 6.3) Enable PAdES Baseline-B profile

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineB()
 ->sign();
```

### 6.4) Enable PAdES Baseline-T profile

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineT()
 ->sign();
```

In `PAdES-T` mode, timestamp must be active (for example, `withTimestamp(...)`).

### 6.5) Enable PAdES Baseline-LT profile

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineLT()
 ->sign();
```

In `PAdES-LT` mode, besides timestamping, the library applies DSS enrichment with certificates extracted from CMS/RFC3161 signatures.

### 6.6) Enable PAdES Baseline-LTA profile

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineLTA()
 ->sign();
```

In `PAdES-LTA` mode, after LT enrichment, the library adds one extra archival `Document Timestamp` on the final document revision.

### 6.7) Define document certification (DocMDP)

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\CertificationLevel;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withCertificationLevel(CertificationLevel::FormFillAndSignatures)
 ->sign();
```

Available levels:

- `CertificationLevel::NoChangesAllowed` (`1`): no changes allowed after certification.
- `CertificationLevel::FormFillAndSignatures` (`2`): allows form filling and additional signatures.
- `CertificationLevel::FormFillSignaturesAndAnnotations` (`3`): allows forms, signatures, and annotations.

Default behavior:

- Without `withCertificationLevel(...)`, DocMDP is not explicitly set (`null`).
- In `withBrazilPolicy(...)`, the library forces `CertificationLevel::FormFillAndSignatures` (level `2`).

### 6.8) Brazil policy mode (br-iti)

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilSignaturePolicyOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withBrazilPolicy(new BrazilSignaturePolicyOptionsDto(
     tsaUrl: 'https://tsa.your-icpbrasil-provider.com',
     hashAlgorithm: 'sha256',
     timeoutSeconds: 20,
     certReq: true,
 ))
 ->sign();
```

This preset applies `PAdES-LTA` + `DocMDP=2` + explicit policy timestamp.

It also declares the ICP-Brasil signature policy **AD-RT v1.3** in the CMS signed attributes (`id-aa-ets-sigPolicyId`, with the policy hash and URI from the official list `LPA_PAdES.der`) and, as AD-RT requires, adds a signature timestamp from the configured TSA to the CMS (`id-aa-signatureTimeStampToken`). To declare AD-RB instead (no signature timestamp required):

```php
use SignerPHP\PdfSigner\Application\DTO\IcpBrasilPadesPolicy;

$policy = BrazilSignaturePolicyOptionsDto::tsa('https://tsa.your-provider.com')
 ->withSignaturePolicy(IcpBrasilPadesPolicy::AdRbV1_3);
```

Any PAdES signature can declare an explicit policy with `withSignaturePolicy(...)` (an `IcpBrasilPadesPolicy` or a custom `SignaturePolicyIdentifierDto`). AD-RT needs a TSA (`withTimestamp(...)`); the external signing lifecycle supports AD-RB only for now. AD-RC and AD-RA are not offered yet.

To switch quickly to another TSA:

```php
$policy = BrazilSignaturePolicyOptionsDto::tsa('https://tsa.your-provider.com')
 ->withHashAlgorithm('sha256')
 ->withTimeoutSeconds(20);
```

SERPRO support (homologation):

- OAuth2 token: `https://gateway.apiserpro.serpro.gov.br/token`
- ASN.1 timestamp endpoint: `https://gateway.apiserpro.serpro.gov.br/apitimestamp/v1/stamps-asn1`

SERPRO helper example:

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilSignaturePolicyOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withBrazilPolicy(BrazilSignaturePolicyOptionsDto::serpro(
     consumerKey: 'YOUR_CONSUMER_KEY',
     consumerSecret: 'YOUR_CONSUMER_SECRET',
     hashAlgorithm: 'sha256',
     timeoutSeconds: 20
 ))
 ->sign();
```

### 7) Protect PDF (block copy/print/modify)

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\ProtectionOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$protectedPdf = Signer::protection()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withProtection(ProtectionOptionsDto::preventCopy(
     ownerPassword: 'owner-secret',
     userPassword: ''
 ))
 ->protect();

file_put_contents('/tmp/output-protected.pdf', $protectedPdf);
```

### 8) Recommended flow: protect and sign in the same builder

Use this flow to avoid ordering mistakes and ensure the signature is applied on the already protected PDF.

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\ProtectionOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedProtectedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withProtection(ProtectionOptionsDto::preventCopy(
     ownerPassword: 'owner-secret',
     userPassword: ''
 ))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->protectThenSign();

file_put_contents('/tmp/output-protected-signed.pdf', $signedProtectedPdf);
```

The signature revision of a protected PDF is encrypted with the document key, like the rest of the file (only the signature `/Contents` stays in clear, as ISO 32000-2 requires). The same applies when you sign a PDF that was already protected, for example a second signature: a PDF without a user password is opened automatically; otherwise pass its user or owner password.

```php
$secondSignature = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/output-protected-signed.pdf'))
 ->withPdfPassword('user-or-owner-password') // not needed when the PDF has no user password
 ->withCertificatePath('/tmp/other-certificate.pfx', 'secret-password')
 ->sign();
```

Encrypted inputs protected with AES-256 (R6), AES-128 (R4) or RC4 (R2/R3) are supported.

### 9) Validate digital signatures in a PDF

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->validate();

if (! $validation->hasSignatures) {
 // PDF has no signatures
}

if ($validation->allValid) {
 // all signatures were verified
}
```

### 9.1) Validation with trust chain (trust store)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->enableTrustChainValidation('/etc/ssl/certs/ca-certificates.crt') // optional; if omitted, discovers the configured or system CA bundle
 ->validate();

foreach ($validation->entries as $entry) {
 var_dump($entry->trustValid); // true|false|null
}
```

For general chain validation, an explicit signing trust store takes precedence. Without one, the PHP setting `openssl.cafile` is authoritative when nonempty; otherwise the library discovers a system/default CA bundle. A missing, unreadable or unusable explicitly selected bundle causes trust validation to fail rather than silently widening trust to another set of CAs. PHP's CA file may be configured for TLS, not document signing: supply a dedicated signing trust store when those trust policies differ.

### 9.2) Validation with Brazil policy mode (br-iti)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withBrazilPolicy('/path/to/icp-brasil-bundle.pem')
 ->validate();
```

`withBrazilPolicy(...)` trust store precedence:

- If `trustStorePath` is provided, it is used directly.
- If `trustStorePath` is `null`, the library automatically builds/updates a local cached ICP-Brasil bundle and uses it. An unchanged aggregate is reused when its bytes match the bundle reconstructed from the available anchor files, even if the aggregate cannot be rewritten. If a different bundle is required but cannot be written, validation fails. General CA bundles are never substituted for the Brazil-policy bundle.

If `trustStorePath` is `null`, `br-iti` mode builds an ICP-Brasil trust anchors bundle automatically in local cache:

- default directory: `sys_get_temp_dir()/signer-php/trust-anchors`
- default URLs:
 - `http://acraiz.icpbrasil.gov.br/Certificado_AC_Raiz.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv2.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv6.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv7.crt`

In `br-iti` mode, validation also verifies ICP-Brasil PAdES policy list (LPA):

- `https://politicas.icpbrasil.gov.br/LPA_PAdES.der`
- `https://politicas.icpbrasil.gov.br/LPA_PAdES.p7s`

You can override these URLs:

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilPolicyLpaUrlsDto;
use SignerPHP\PdfSigner\Application\DTO\BrazilTrustAnchorsOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withBrazilPolicy(
   '/path/to/icp-brasil-bundle.pem',
   new BrazilPolicyLpaUrlsDto(
     lpaUrlAsn1Pades: 'https://your-endpoint/LPA_PAdES.der',
     lpaUrlAsn1SignaturePades: 'https://your-endpoint/LPA_PAdES.p7s',
   ),
   new BrazilTrustAnchorsOptionsDto(
     directory: '/tmp/my-trust-anchors-cache',
     urls: [
       'http://acraiz.icpbrasil.gov.br/Certificado_AC_Raiz.crt',
       'http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv7.crt',
     ],
   ),
 )
 ->validate();
```

### 9.3) How to interpret `trustValid` and `policyValid`

- `trustValid = true`: certificate chain is valid for the trust store in use.
- `trustValid = false`: chain is invalid, incomplete, or not trusted by the trust store in use.
- `trustValid = null`: trust chain validation was not executed for that signature.
- `policyValid = true`: PAdES LPA check (ICP-Brasil or overridden URLs) passed.
- `policyValid = false`: policy/LPA check failed for that signature.
- `policyValid = null`: policy mode was not requested in the flow.

## Signature inspection via CLI

Besides signing, the project provides `bin/signer-inspect` for technical diagnostics of signed PDFs.

### Basic usage

```bash
php bin/signer-inspect --input=/tmp/output-signed.pdf
```

### JSON output

```bash
php bin/signer-inspect --input=/tmp/output-signed.pdf --json
```

Main inspection fields:

- `inferred_profile`: inferred profile (`pades-baseline-b`, `t`, `lt`, `lta`).
- `features`: presence of `DSS`, `VRI`, `DocMDP`, `OCSPs`, `CRLs`.
- `revocation_endpoints`: OCSP/CRL endpoints per discovered certificate.
- `revocation_risk_summary`: connectivity/missing-endpoint risk flags.

This inspection helps explain warnings reported by external validators (for example CRL/OCSP connectivity issues).

## Environment diagnostics via CLI

Use `bin/signer-doctor` to quickly validate runtime dependencies (PHP version, required extensions, OpenSSL binary and `openssl ts`, and temporary directory access).

```bash
php bin/signer-doctor
```

```bash
php bin/signer-doctor --json
```

## Recommended flow (Brazil/ITI)

1. Sign with `--policy=br-iti` using `bin/signer-sign`.
2. Validate programmatically with `Signer::validation()->withBrazilPolicy(...)`.
3. Inspect final PDF with `bin/signer-inspect --json`.
4. If revocation warnings appear, check `revocation_risk_summary` and endpoint availability for OCSP/CRL URLs.

## Running with Docker Compose

This project already includes `docker-compose.yml` and `Dockerfile` for the `app` service.

### 1) Create external network (first time only)

```bash
docker network create kool_global
```

### 2) Start the service

```bash
docker compose up -d --build
```

### 3) Install dependencies

```bash
docker compose exec app composer install
```

### 4) Run tests

```bash
docker compose exec app php ./vendor/bin/pest --configuration phpunit.xml tests
```

### 5) Stop environment

```bash
docker compose down
```

## Sign using command line (CLI)

The project provides `bin/signer-sign`, `bin/signer-inspect`, and `bin/signer-doctor`.

### Basic usage

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-signed.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password'
```

### Example with PAdES Baseline-B and explicit timestamp

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-signed.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --pades-baseline-b \
 --timestamp-url='https://tsa.example.com' \
 --timestamp-hash='sha256' \
 --timestamp-timeout=20
```

### Example with DocMDP certification

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-certified.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --certification-level=2
```

### Example with Brazil policy in CLI

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-br-iti.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --policy=br-iti \
 --policy-serpro-consumer-key='YOUR_CONSUMER_KEY' \
 --policy-serpro-consumer-secret='YOUR_CONSUMER_SECRET' \
 --policy-timestamp-hash='sha256' \
 --policy-timestamp-timeout=20
```

### Example with PAdES Baseline-LT

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-signed-lt.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --pades-baseline-lt \
 --timestamp-url='https://freetsa.org/tsr' \
 --timestamp-hash='sha256' \
 --timestamp-timeout=20
```

### Example with PAdES Baseline-LTA

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-signed-lta.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --pades-baseline-lta \
 --timestamp-url='https://freetsa.org/tsr' \
 --timestamp-hash='sha256' \
 --timestamp-timeout=20
```

### Options help

```bash
php bin/signer-sign --help
```

## Exceptions you should handle

- `SignerPHP\\PdfSigner\\Domain\\Exception\\InvalidCertificateException` (`reason()` returns an `InvalidCertificateReason`)
- `SignerPHP\\PdfSigner\\Domain\\Exception\\SignProcessException`
- `SignerPHP\\PdfSigner\\Domain\\Exception\\SignerException`

## Operational requirements

- For RFC3161 timestamping, host `openssl` must support `openssl ts`.
- PDF permissions protection is implemented in pure PHP (AES-256 by default, AES-128 with `keyLengthBits: 128`); no external binary is needed.
- If you use the public default TSA, consider availability/SLA for production and prefer a dedicated provider.

## Implementation notes

- A digital signature covers specific PDF bytes (`ByteRange`). Because of that, operations that rewrite file bytes should run before signing.
- Validation checks `ByteRange` integrity and CMS/PKCS#7 cryptographic validity with OpenSSL. Optionally, it can validate trust chain (`enableTrustChainValidation(...)`) and Brazil policy (`withBrazilPolicy(...)`).
- Trust chain validation is native PHP (no `openssl` CLI) and covers a subset of RFC 5280: issuer chaining, signatures, validity at the reference time, CA basicConstraints/pathLen, keyCertSign and weak algorithms/keys. It fails closed on what it does not enforce (unknown critical extensions, name/policy constraints) and does not check revocation. Issuer and subject names are compared as OpenSSL does (string types converted to UTF-8, whitespace collapsed, ASCII case ignored).
- Every certificate in a custom trust bundle is treated as a trust anchor, including intermediates that are not self-signed roots (partial-chain behaviour, like OpenSSL's `-partial_chain`): a chain is accepted as soon as it reaches any certificate of the bundle, so put only the certificates you actually trust in it. OpenSSL `TRUSTED CERTIFICATE` PEM entries (with auxiliary trust settings) are ignored, not used as anchors; export them as plain `CERTIFICATE` entries if they should be trusted.
- CMS signature values are verified with PHP's OpenSSL extension: RSA PKCS#1 v1.5, RSASSA-PSS and ECDSA with SHA-1, SHA-2 or SHA-3. Two key types are not supported:
  - Ed25519/EdDSA, reported as an unsupported signature algorithm, because PHP's `openssl_verify()` cannot verify EdDSA;
  - RSASSA-PSS-only certificate keys (SubjectPublicKeyInfo `id-RSASSA-PSS`, 1.2.840.113549.1.1.10), whose signatures do not verify because PHP does not expose them as RSA keys. RSASSA-PSS signatures made with an ordinary `rsaEncryption` key are supported.
- PAdES profiles:
  - Baseline-B: `SubFilter /ETSI.CAdES.detached`
  - Baseline-T: Baseline-B + RFC3161
  - Baseline-LT: Baseline-T + `DSS` (`Certs`, `OCSPs`, `CRLs`, `VRI`) with best-effort evidence collection depending on chain endpoint availability
  - Baseline-LTA: Baseline-LT + additional archival `Document Timestamp`
- Before an LT/LTA signature is produced, the signing certificate is checked against the OCSP responders listed in its AIA, natively (no `openssl` CLI). A verified, current "revoked" answer stops signing; unreachable, unverifiable or stale answers are inconclusive and do not block. Only RSA PKCS#1 v1.5 and ECDSA response signatures are verified: OCSP responses signed with RSASSA-PSS or EdDSA (Ed25519/Ed448) are not supported and are treated as inconclusive.
- Default appearance uses `page = 0` and an internal default rectangle; for full control use `withAppearance(...)`.
- Supported PNG bit depths: 1, 2, 4, 8, and 16 bits per channel. 16-bit RGBA and grayscale-alpha PNGs are fully supported including SMask alpha extraction.
- PDF parsing (classic xref, xref streams, object streams, `/Prev`, hybrid `/XRefStm`) is implemented in [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core).

## Running tests

```bash
vendor/bin/pest --configuration phpunit.xml tests
```

The visible-signature tests require PHP GD. Independent PAdES contract tests run
under the existing Pest/PHPUnit runner and use the system `openssl` executable:

```bash
composer tests:conformance
```

These tests are also included in `composer tests:coverage` and the CI
`signing-contracts` suite. They generate disposable RSA/EC certificates, sign
basic PDF and PAdES B-B synchronously, and complete external PAdES signatures
after the preparation process has exited and the private key has been removed.
OpenSSL independently verifies CMS signatures, certificate trust, ASN.1
attributes and certificate hashes; PHP assertions verify PDF `ByteRange`,
`SubFilter` and the `/M` dictionary entry. No additional language runtime or
production dependency is required.

## Code quality

```bash
composer pint:check
composer pint:fix
composer security:audit
composer tests:coverage
composer psalm
composer deptrac
composer infection
```
