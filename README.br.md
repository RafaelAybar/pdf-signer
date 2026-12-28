# Signer PHP (`signerphp/pdf-signer`)

[![Packagist](https://img.shields.io/packagist/v/signerphp/pdf-signer.svg)](https://packagist.org/packages/signerphp/pdf-signer)

Biblioteca PHP para assinar PDFs digitalmente com certificado A1 (`.pfx/.p12`), com API simples e foco em produtividade.

O parse e a serialização incremental do PDF ficam no pacote irmão [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core). Este pacote cuida de assinatura, timestamp, PAdES, LTV, validação e proteção. A API pública é `SignerPHP\PdfSigner\Presentation\Signer`.

## O que este projeto resolve

Se você precisa assinar PDFs no backend com validade criptográfica, esta biblioteca oferece um fluxo direto para:

- aplicar assinatura digital em PDF
- incluir metadados do assinante
- adicionar assinatura visível (imagem)
- aplicar carimbo de tempo RFC3161 (TSA)
- assinar o mesmo PDF múltiplas vezes (fluxo incremental)

## Principais features

- Assinatura digital com PKCS#12 (`.pfx/.p12`)
- API fluida via builder (`Signer::signer()`)
- Assinatura invisível
- Assinatura visível com imagem (`PNG`/`JPEG`)
- Aparência visível padrão automática (com fallback interno)
- Metadados de assinatura (`name`, `contactInfo`, `reason`, `location`)
- Certificação DocMDP (níveis 1, 2 e 3)
- Modo de política Brasil (`br-iti`) com preset para assinatura
- Perfil PAdES Baseline-B (SubFilter `ETSI.CAdES.detached`)
- Perfil PAdES Baseline-T (PAdES-B + timestamp obrigatório)
- Perfil PAdES Baseline-LT (PAdES-T + DSS/Certs embutidos)
- Perfil PAdES Baseline-LTA (PAdES-LT + timestamp arquivístico adicional)

Consulte [atributos CMS e limitações de perfis](docs/pades-cms-profiles.md) para a cobertura e as evidências de conformidade.
- Múltiplas assinaturas no mesmo documento
- Carimbo de tempo RFC3161 opcional
- Carimbo de tempo RFC3161 com TSA público padrão quando habilitado (`withTimestamp()`)
- Proteção de PDF por permissões (ex.: bloquear cópia de conteúdo)
- Validação de assinaturas digitais já existentes no PDF
- Provedores de certificado em nuvem (VIDaaS, IntegraICP, BirdID) via assinatura externa

## Requisitos

- PHP `^8.2`
- `ext-openssl`
- `ext-curl`
- recomendado: `ext-zlib` e `ext-fileinfo`

## Instalação

Instale via Composer:

```bash
composer require signerphp/pdf-signer
```

O Composer também instala o [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core), responsável pelo parse e pela serialização incremental do PDF.

## Arquitetura

```
signerphp/pdf-signer
        |
        +-- signerphp/pdf-core     parse de PDF, xref, ByteRange, update incremental
        |
        +-- CMS / PAdES / LTV      container da assinatura, timestamp, DSS
        |
        +-- SignatureProvider      operação com a private key (OpenSSL local por padrão)
```

O `pdf-core` nunca depende do `pdf-signer`. A assinatura local com PKCS#12 é o padrão; provedores CSC/HSM ainda não fazem parte da API pública.

## Como usar

### 1) Assinatura básica

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->sign();

file_put_contents('/tmp/output-signed.pdf', $signedPdf);
```

Por padrão, a biblioteca aplica uma aparência visível fallback com carimbo interno estilizado (imagem interna + posição padrão), para simplificar o uso.

Se você já tiver o PKCS#12 em memória, use conteúdo em vez de caminho:

```php
$pkcs12 = file_get_contents('/tmp/certificate.pfx');

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificateContent($pkcs12, 'secret-password')
 ->sign();
```

#### Arquivos `.pfx` antigos (RC2-40 / 3DES)

O OpenSSL 3 e versões posteriores não leem algumas exportações PKCS#12 antigas. Por padrão, o assinador usa só o leitor nativo; `Signer::signer(allowLegacyPkcs12: true)` (ou `--allow-legacy-pkcs12`) ativa um decodificador em memória com limites, e `Signer::pkcs12()` lê ou normaliza os mesmos arquivos antes de assinar. Consulte o [guia de PKCS#12 legado](docs/legacy-pkcs12.md) para os limites e as instruções de reexportação.

#### Certificados em nuvem pelo IntegraICP

O adaptador IntegraICP v3 oferece autorização S256, consulta de provedores, descoberta do certificado autorizado e assinatura RAW pelos contratos de assinatura remota. Consulte o [guia de integração](docs/integraicp.md) para o exemplo completo e os requisitos de produção.

#### Certificados em nuvem pelo BirdID

O adaptador BirdID cobre descoberta de usuário, OAuth (authorization code), grant por OTP (`pwd_authorize`), descoberta de certificado e assinatura RAW (hash em hexadecimal) pelos mesmos contratos de assinatura remota. A montagem CMS/PAdES fica nesta biblioteca — CESS não é necessário. Consulte o [guia de integração](docs/birdid.md).

### 2) Assinatura com metadados

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureActorDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureMetadataDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$metadata = new SignatureMetadataDto(
 reason: 'Contract approval',
 location: 'Sao Paulo - BR',
 actor: new SignatureActorDto(
    name: 'Jeidison Farias',
    contactInfo: 'jeidison@example.com'
 )
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withMetadata($metadata)
 ->sign();
```

### 3) Assinatura visível com imagem

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$appearance = new SignatureAppearanceDto(
 imagePath: '/tmp/signature.png',
 rect: [350, 770, 500, 830], // [x1, y1, x2, y2]
 page: 0 // índice 0-based
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withAppearance($appearance)
 ->sign();
```

### 4) Assinatura visível com imagem em base64

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\SignatureAppearanceDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$base64Image = base64_encode(file_get_contents('/tmp/signature.png'));

$appearance = new SignatureAppearanceDto(
 imagePath: $base64Image,
 rect: [350, 770, 500, 830],
 page: 0
);

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withAppearance($appearance)
 ->sign();
```

### 4.1) Desabilitar aparência padrão (assinatura invisível)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withoutDefaultAppearance()
 ->sign();
```

### 5) Múltiplas assinaturas no mesmo PDF

Use a saída assinada como entrada da próxima assinatura:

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

### 6) Assinatura com carimbo de tempo (RFC3161)

Para habilitar carimbo de tempo com configuração padrão, use `withTimestamp()`.
Nesse caso, a lib usa um TSA público padrão (`https://freetsa.org/tsr`).

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withTimestamp()
 ->sign();
```

Se quiser customizar o TSA apenas nesse fluxo, use `withTimestamp(new TimestampOptionsDto(...))`.

### 6.1) Trocar o TSA padrão para este fluxo

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withDefaultTimestampProfile(new TimestampOptionsDto(
   tsaUrl: 'https://timestamp.seu-provedor.com',
   hashAlgorithm: 'sha256',
   certReq: true,
   username: null,
   password: null,
   timeoutSeconds: 15
 ))
 ->sign();
```

### 6.2) Desabilitar timestamp padrão

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withoutTimestamp()
 ->sign();
```

### 6.3) Teste real de TSA e geração de token (RFC3161)

Para fluxos de SaaS/API, você pode executar a rotina real do TSA (não só ping de endpoint) usando a fachada de timestamp:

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
    throw new RuntimeException('Teste de TSA falhou: '.($connection->message ?? 'erro desconhecido'));
}

$tokenHex = $tsa
 ->withContent('conteudo-de-prova')
 ->requestTokenHex();
```

### 6.3) Habilitar perfil PAdES Baseline-B

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineB()
 ->sign();
```

### 6.4) Habilitar perfil PAdES Baseline-T

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineT()
 ->sign();
```

No perfil `PAdES-T`, a assinatura exige timestamp ativo (ex.: `withTimestamp(...)`).

### 6.5) Habilitar perfil PAdES Baseline-LT

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineLT()
 ->sign();
```

No perfil `PAdES-LT`, além do timestamp, a lib aplica enriquecimento DSS com certificados extraídos das assinaturas CMS/RFC3161.

### 6.6) Habilitar perfil PAdES Baseline-LTA

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withPadesBaselineLTA()
 ->sign();
```

No perfil `PAdES-LTA`, após o enriquecimento LT, a lib aplica um novo `Document Timestamp` arquivístico sobre o documento final.

### 6.7) Definir certificação do documento (DocMDP)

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

Níveis disponíveis:

- `CertificationLevel::NoChangesAllowed` (`1`): não permite alterações após certificação.
- `CertificationLevel::FormFillAndSignatures` (`2`): permite preencher formulários e novas assinaturas.
- `CertificationLevel::FormFillSignaturesAndAnnotations` (`3`): permite formulários, assinaturas e anotações.

Padrão:

- Sem `withCertificationLevel(...)`, o DocMDP não é definido explicitamente (`null`).
- Em `withBrazilPolicy(...)`, a biblioteca força `CertificationLevel::FormFillAndSignatures` (nível `2`).

### 6.8) Modo política Brasil (br-iti)

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilSignaturePolicyOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withBrazilPolicy(new BrazilSignaturePolicyOptionsDto(
     tsaUrl: 'https://tsa.seu-provedor-icpbrasil.com',
     hashAlgorithm: 'sha256',
     timeoutSeconds: 20,
     certReq: true,
 ))
 ->sign();
```

Esse preset aplica `PAdES-LTA` + `DocMDP=2` + timestamp explícito de política.

Ele também declara a política de assinatura ICP-Brasil **AD-RT v1.3** nos atributos assinados do CMS (`id-aa-ets-sigPolicyId`, com o hash e a URI da política conforme a lista oficial `LPA_PAdES.der`) e, como a AD-RT exige, adiciona ao CMS um carimbo do tempo da assinatura emitido pela TSA configurada (`id-aa-signatureTimeStampToken`). Para declarar AD-RB (sem carimbo do tempo obrigatório):

```php
use SignerPHP\PdfSigner\Application\DTO\IcpBrasilPadesPolicy;

$policy = BrazilSignaturePolicyOptionsDto::tsa('https://tsa.seu-provedor.com.br')
 ->withSignaturePolicy(IcpBrasilPadesPolicy::AdRbV1_3);
```

Qualquer assinatura PAdES pode declarar uma política explícita com `withSignaturePolicy(...)` (um `IcpBrasilPadesPolicy` ou um `SignaturePolicyIdentifierDto` próprio). A AD-RT exige TSA (`withTimestamp(...)`); o fluxo de assinatura externa suporta apenas AD-RB por enquanto. AD-RC e AD-RA ainda não são oferecidas.

Para trocar facilmente para outro TSA:

```php
$policy = BrazilSignaturePolicyOptionsDto::tsa('https://tsa.seu-provedor.com')
 ->withHashAlgorithm('sha256')
 ->withTimeoutSeconds(20);
```

Suporte SERPRO (testado):

- token OAuth2: `https://gateway.apiserpro.serpro.gov.br/token`
- carimbo ASN.1: `https://gateway.apiserpro.serpro.gov.br/apitimestamp/v1/stamps-asn1`

Exemplo com helper SERPRO:

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilSignaturePolicyOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$signedPdf = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withCertificatePath('/tmp/certificate.pfx', 'secret-password')
 ->withBrazilPolicy(BrazilSignaturePolicyOptionsDto::serpro(
     consumerKey: 'SEU_CONSUMER_KEY',
     consumerSecret: 'SEU_CONSUMER_SECRET',
     hashAlgorithm: 'sha256',
     timeoutSeconds: 20
 ))
 ->sign();
```

### 7) Proteger e Assinar PDF (bloquear cópia/impressão/modificação)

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

### 8) Fluxo recomendado: proteger e assinar no mesmo builder

Use este fluxo quando você quer evitar erro de ordem e garantir que a assinatura seja aplicada sobre a versão já protegida.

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

A revisão da assinatura de um PDF protegido é cifrada com a chave do documento, como o restante do arquivo (só o `/Contents` da assinatura fica em claro, como exige a ISO 32000-2). O mesmo vale ao assinar um PDF que já estava protegido, por exemplo numa segunda assinatura: um PDF sem senha de usuário é aberto automaticamente; caso contrário, informe a senha de usuário ou de dono.

```php
$segundaAssinatura = Signer::signer()
 ->withPdfContent(file_get_contents('/tmp/output-protected-signed.pdf'))
 ->withPdfPassword('senha-de-usuario-ou-de-dono') // dispensável quando o PDF não tem senha de usuário
 ->withCertificatePath('/tmp/outro-certificado.pfx', 'senha-secreta')
 ->sign();
```

São aceitos PDFs protegidos com AES-256 (R6), AES-128 (R4) ou RC4 (R2/R3).

### 9) Validar assinaturas digitais de um PDF

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->validate();

if (! $validation->hasSignatures) {
 // PDF sem assinaturas
}

if ($validation->allValid) {
 // todas as assinaturas verificadas
}
```

### 9.1) Validação com cadeia de confiança (trust store)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->enableTrustChainValidation('/etc/ssl/certs/ca-certificates.crt') // opcional; se omitido busca o bundle de CAs configurado ou do sistema
 ->validate();

foreach ($validation->entries as $entry) {
 var_dump($entry->trustValid); // true|false|null
}
```

Na validação geral da cadeia, a trust store de assinatura informada explicitamente tem precedência. Sem ela, a configuração PHP `openssl.cafile` é usada como fonte de confiança quando não vazia; caso contrário, a biblioteca busca um bundle de CAs do sistema. Se o bundle selecionado explicitamente estiver ausente, ilegível ou inutilizável, a validação de confiança falha em vez de ampliar silenciosamente o conjunto de CAs confiáveis. O arquivo de CAs do PHP pode estar configurado para TLS, e não para assinatura de documentos: informe uma trust store específica para assinatura quando essas políticas de confiança forem diferentes.

### 9.2) Validação no modo política Brasil (br-iti)

```php
<?php

use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withBrazilPolicy('/caminho/icp-brasil-bundle.pem')
 ->validate();
```

Precedência do trust store no `withBrazilPolicy(...)`:

- Se `trustStorePath` for informado, ele é usado diretamente.
- Se `trustStorePath` for `null`, a lib monta/atualiza automaticamente um bundle ICP-Brasil em cache local e usa esse bundle. O agregado inalterado é reutilizado quando seus bytes correspondem ao bundle reconstruído a partir dos arquivos de âncoras disponíveis, mesmo sem permissão para regravá-lo. Se for necessário um bundle diferente e não for possível gravá-lo, a validação falha. Bundles genéricos de CAs nunca substituem o bundle da política Brasil.

Se `trustStorePath` for `null`, o modo `br-iti` monta automaticamente um bundle de trust anchors da ICP-Brasil em cache local:

- diretório padrão: `sys_get_temp_dir()/signer-php/trust-anchors`
- URLs padrão:
 - `http://acraiz.icpbrasil.gov.br/Certificado_AC_Raiz.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv2.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv6.crt`
 - `http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv7.crt`

No modo `br-iti`, a validação também verifica a LPA PAdES da ICP-Brasil:

- `https://politicas.icpbrasil.gov.br/LPA_PAdES.der`
- `https://politicas.icpbrasil.gov.br/LPA_PAdES.p7s`

Você pode sobrescrever essas URLs:

```php
<?php

use SignerPHP\PdfSigner\Application\DTO\BrazilPolicyLpaUrlsDto;
use SignerPHP\PdfSigner\Application\DTO\BrazilTrustAnchorsOptionsDto;
use SignerPHP\PdfSigner\Presentation\Signer;

$validation = Signer::validation()
 ->withPdfContent(file_get_contents('/tmp/input.pdf'))
 ->withBrazilPolicy(
    '/caminho/icp-brasil-bundle.pem',
     new BrazilPolicyLpaUrlsDto(
         lpaUrlAsn1Pades: 'https://seu-endpoint/LPA_PAdES.der',
         lpaUrlAsn1SignaturePades: 'https://seu-endpoint/LPA_PAdES.p7s',
     ),
     new BrazilTrustAnchorsOptionsDto(
         directory: '/tmp/meu-cache-trust-anchors',
         urls: [
             'http://acraiz.icpbrasil.gov.br/Certificado_AC_Raiz.crt',
             'http://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv7.crt',
         ],
     ),
 )
 ->validate();
```

### 9.3) Como interpretar `trustValid` e `policyValid`

- `trustValid = true`: cadeia de certificados válida para a trust store usada.
- `trustValid = false`: cadeia inválida, incompleta ou não confiável para a trust store usada.
- `trustValid = null`: validação de cadeia não executada para aquela assinatura.
- `policyValid = true`: verificação da LPA PAdES (ICP-Brasil ou URLs sobrescritas) passou.
- `policyValid = false`: política/LPA não validou para a assinatura.
- `policyValid = null`: política não foi solicitada no fluxo.

## Inspeção de assinatura via CLI

Além do comando de assinatura, o projeto expõe `bin/signer-inspect` para diagnóstico técnico de PDFs assinados.

### Uso básico

```bash
php bin/signer-inspect --input=/tmp/output-signed.pdf
```

### Saída JSON

```bash
php bin/signer-inspect --input=/tmp/output-signed.pdf --json
```

Campos principais da inspeção:

- `inferred_profile`: perfil inferido (`pades-baseline-b`, `t`, `lt`, `lta`).
- `features`: presença de `DSS`, `VRI`, `DocMDP`, `OCSPs`, `CRLs`.
- `revocation_endpoints`: OCSP/CRL por certificado encontrado.
- `revocation_risk_summary`: flags de risco de conectividade e ausência de endpoints.

Essa inspeção ajuda a explicar avisos em validadores externos (ex.: indisponibilidade de CRL/OCSP).

## Diagnóstico de ambiente via CLI

Use `bin/signer-doctor` para validar rapidamente dependências de runtime (versão do PHP, extensões obrigatórias, binário OpenSSL e `openssl ts` e acesso ao diretório temporário).

```bash
php bin/signer-doctor
```

```bash
php bin/signer-doctor --json
```

## Fluxo recomendado (Brasil/ITI)

1. Assine com `--policy=br-iti` no `bin/signer-sign`.
2. Valide programaticamente com `Signer::validation()->withBrazilPolicy(...)`.
3. Inspecione o PDF final com `bin/signer-inspect --json`.
4. Se houver ressalvas de revogação, confira `revocation_risk_summary` e a disponibilidade dos endpoints de OCSP/CRL.

## Assinando via linha de comando (CLI)

O projeto expõe os executáveis `bin/signer-sign`, `bin/signer-inspect` e `bin/signer-doctor`.

### Uso básico

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-signed.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password'
```

### Exemplo com PAdES Baseline-B e timestamp explícito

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

### Exemplo com certificação DocMDP

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-certified.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --certification-level=2
```

### Exemplo com política Brasil no CLI

```bash
php bin/signer-sign \
 --input=/tmp/input.pdf \
 --output=/tmp/output-br-iti.pdf \
 --cert=/tmp/certificate.pfx \
 --password='secret-password' \
 --policy=br-iti \
 --policy-serpro-consumer-key='SEU_CONSUMER_KEY' \
 --policy-serpro-consumer-secret='SEU_CONSUMER_SECRET' \
 --policy-timestamp-hash='sha256' \
 --policy-timestamp-timeout=20
```

### Exemplo com PAdES Baseline-LT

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

### Exemplo com PAdES Baseline-LTA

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

### Ajuda de opções

```bash
php bin/signer-sign --help
```

## Exceções que você deve tratar

- `SignerPHP\\PdfSigner\\Domain\\Exception\\InvalidCertificateException` (`reason()` retorna um `InvalidCertificateReason`)
- `SignerPHP\\PdfSigner\\Domain\\Exception\\SignProcessException`
- `SignerPHP\\PdfSigner\\Domain\\Exception\\SignerException`

## Requisitos operacionais

- Para timestamp RFC3161, o host precisa ter `openssl` com suporte ao comando `openssl ts`.
- A proteção de PDF por permissões é feita em PHP puro (AES-256 por padrão, AES-128 com `keyLengthBits: 128`); nenhum binário externo é necessário.
- Se usar TSA público padrão, considere disponibilidade/SLA em produção e prefira um provedor dedicado.

## Notas de implementação

- A assinatura digital cobre bytes específicos do PDF (`ByteRange`). Por isso, operações que regravem o arquivo devem ocorrer antes da assinatura.
- A validação verifica integridade (`ByteRange`) e validade criptográfica CMS/PKCS#7 com OpenSSL. Opcionalmente, pode validar cadeia de confiança via trust store (`enableTrustChainValidation(...)`) e política Brasil (`withBrazilPolicy(...)`).
- A validação da cadeia de confiança é feita em PHP nativo (sem o `openssl` de linha de comando) e cobre um subconjunto da RFC 5280: encadeamento de emissores, assinaturas, validade na data de referência, basicConstraints/pathLen de CA, keyCertSign e algoritmos/chaves fracos. Ela rejeita o que não aplica (extensões críticas desconhecidas, restrições de nomes e de políticas) e não verifica revogação. Os nomes de emissor e titular são comparados como o OpenSSL faz (tipos de string convertidos para UTF-8, espaços colapsados, maiúsculas/minúsculas ASCII ignoradas).
- Todo certificado de um bundle de confiança personalizado é tratado como âncora de confiança, inclusive intermediárias que não são raízes autoassinadas (comportamento de cadeia parcial, como o `-partial_chain` do OpenSSL): a cadeia é aceita assim que alcança qualquer certificado do bundle, então inclua nele apenas os certificados em que você realmente confia. Entradas PEM `TRUSTED CERTIFICATE` do OpenSSL (com configurações auxiliares de confiança) são ignoradas e não viram âncoras; exporte-as como entradas `CERTIFICATE` comuns se devem ser confiáveis.
- O valor das assinaturas CMS é verificado com a extensão OpenSSL do PHP: RSA PKCS#1 v1.5, RSASSA-PSS e ECDSA com SHA-1, SHA-2 ou SHA-3. Dois tipos de chave não são suportados:
  - Ed25519/EdDSA, informado como algoritmo de assinatura não suportado, porque o `openssl_verify()` do PHP não verifica EdDSA;
  - chaves de certificado exclusivas de RSASSA-PSS (SubjectPublicKeyInfo `id-RSASSA-PSS`, 1.2.840.113549.1.1.10), cujas assinaturas não verificam porque o PHP não as expõe como chaves RSA. Assinaturas RSASSA-PSS feitas com uma chave `rsaEncryption` comum são suportadas.
- Perfis PAdES:
  - Baseline-B: `SubFilter /ETSI.CAdES.detached`
  - Baseline-T: Baseline-B + RFC3161
  - Baseline-LT: Baseline-T + `DSS` (`Certs`, `OCSPs`, `CRLs`, `VRI`) com coleta best-effort conforme disponibilidade dos endpoints da cadeia
  - Baseline-LTA: Baseline-LT + `Document Timestamp` arquivístico adicional
- Antes de produzir uma assinatura LT/LTA, o certificado do signatário é consultado nos responders OCSP listados no seu AIA, de forma nativa (sem o `openssl` de linha de comando). Uma resposta "revoked" verificada e atual interrompe a assinatura; respostas inacessíveis, não verificáveis ou desatualizadas são inconclusivas e não bloqueiam. Só assinaturas de resposta RSA PKCS#1 v1.5 e ECDSA são verificadas: respostas OCSP assinadas com RSASSA-PSS ou EdDSA (Ed25519/Ed448) não são suportadas e são tratadas como inconclusivas.
- A aparência padrão usa `page = 0` e retângulo interno padrão; para controle total, use `withAppearance(...)`.
- Profundidades PNG suportadas: 1, 2, 4, 8 e 16 bits por canal, incluindo RGBA 16-bit e extração de alpha via SMask.
- O parse de PDF (xref clássico, xref stream, object streams, `/Prev`, hybrid `/XRefStm`) está no [`signerphp/pdf-core`](https://packagist.org/packages/signerphp/pdf-core).

## Executando os testes

```bash
vendor/bin/pest --configuration phpunit.xml tests
```

Os testes de aparência visual exigem PHP GD. Os testes de conformidade PAdES
utilizam o mesmo Pest/PHPUnit do projeto, além do executável `openssl`:

```bash
composer tests:conformance
```

Eles também são executados por `composer tests:coverage` e pela suíte
`signing-contracts` da CI. O teste gera certificados RSA/EC descartáveis,
assina PDFs básicos e PAdES B-B, e conclui assinaturas externas em outro
processo, após excluir a chave privada. O OpenSSL verifica independentemente
as assinaturas CMS, os certificados, os atributos ASN.1 e os hashes; as
asserções PHP verificam `ByteRange`, `SubFilter` e `/M`. Não há dependências
adicionais de linguagem ou de produção.

## Qualidade de código

```bash
composer pint:check
composer pint:fix
composer security:audit
composer tests:coverage
composer psalm
composer deptrac
composer infection
```
