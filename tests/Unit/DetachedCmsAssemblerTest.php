<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\Contract\SignatureProviderInterface;
use SignerPHP\PdfSigner\Application\DTO\HashAlgorithm;
use SignerPHP\PdfSigner\Application\DTO\IcpBrasilPadesPolicy;
use SignerPHP\PdfSigner\Application\DTO\SignatureAlgorithm;
use SignerPHP\PdfSigner\Application\DTO\SignatureProfile;
use SignerPHP\PdfSigner\Application\DTO\SignatureValue;
use SignerPHP\PdfSigner\Application\DTO\SigningPayload;
use SignerPHP\PdfSigner\Domain\Exception\SignProcessException;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\DetachedCmsAssembler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\PreparedDetachedCms;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\X509Certificate;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\LocalPrivateKeySignatureProvider;
use SignerPHP\PdfSigner\Tests\Support\Pkcs12Fixture;

final class DetachedCmsAssemblerTest extends TestCase
{
    public function test_sha256_oid_matches_known_der(): void
    {
        self::assertSame('0609608648016503040201', bin2hex(Der::objectIdentifier([2, 16, 840, 1, 101, 3, 4, 2, 1])));
    }

    public function test_assemble_produces_cms_that_openssl_verifies(): void
    {
        $bundle = Pkcs12Fixture::load();
        $payload = "%PDF-1.4\n1 0 obj<<>>endobj\nstartxref\n0\n%%EOF\n";
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);

        $cms = (new DetachedCmsAssembler)->assemble(
            $payload,
            $bundle['cert'],
            $provider,
            signingTime: new \DateTimeImmutable('2024-01-02 03:04:05 UTC'),
        );

        self::assertNotSame('', $cms);
        self::assertTrue(Pkcs12Fixture::cmsVerifies($cms, $payload), 'Detached CMS must verify against the signed PDF bytes.');
    }

    public function test_pades_baseline_has_ess_certificate_reference_without_cms_signing_time(): void
    {
        $rsa = Pkcs12Fixture::load();
        foreach ([SignatureProfile::PadesBaselineB, SignatureProfile::PadesBaselineT, SignatureProfile::PadesBaselineLT, SignatureProfile::PadesBaselineLTA] as $profile) {
            foreach ([$rsa, $this->selfSignedEc()] as $bundle) {
                $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
                foreach ([HashAlgorithm::Sha1, HashAlgorithm::Sha224, HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512] as $algorithm) {
                    $assembler = new DetachedCmsAssembler;
                    $prepared = $assembler->prepare('payload', $bundle['cert'], $algorithm, profile: $profile);
                    $certificate = X509Certificate::fromPem($bundle['cert']);
                    $v2 = $algorithm !== HashAlgorithm::Sha1;
                    $oid = Der::objectIdentifier($v2 ? '1.2.840.113549.1.9.16.2.47' : '1.2.840.113549.1.9.16.2.12');
                    self::assertStringContainsString($oid, $prepared->signedAttributes);
                    self::assertStringContainsString(hash($algorithm->value, $certificate->der, true), $prepared->signedAttributes);
                    $hashOid = match ($algorithm) {
                        HashAlgorithm::Sha224 => '2.16.840.1.101.3.4.2.4',
                        HashAlgorithm::Sha384 => '2.16.840.1.101.3.4.2.2',
                        HashAlgorithm::Sha512 => '2.16.840.1.101.3.4.2.3',
                        default => null,
                    };
                    if ($hashOid !== null) {
                        self::assertStringContainsString(Der::algorithmIdentifier($hashOid, withNullParameters: false), $prepared->signedAttributes);
                        self::assertStringNotContainsString(Der::algorithmIdentifier($hashOid), $prepared->signedAttributes);
                    }
                    self::assertStringNotContainsString(Der::objectIdentifier('1.2.840.113549.1.9.5'), $prepared->signedAttributes);
                    self::assertStringContainsString(Der::objectIdentifier('1.2.840.113549.1.9.3'), $prepared->signedAttributes);
                    self::assertStringContainsString(Der::objectIdentifier('1.2.840.113549.1.9.4'), $prepared->signedAttributes);
                    $cms = $assembler->complete($prepared, $provider->sign(new SigningPayload($prepared->signedAttributes, $algorithm)));
                    self::assertTrue(Pkcs12Fixture::cmsVerifies($cms, 'payload'));
                }
            }
        }
    }

    public function test_openssl_independently_decodes_pades_signed_attributes(): void
    {
        $bundle = Pkcs12Fixture::load();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
        $cms = (new DetachedCmsAssembler)->assemble('payload', $bundle['cert'], $provider, profile: SignatureProfile::PadesBaselineB);
        $filename = tempnam(sys_get_temp_dir(), 'pades-cms-');
        self::assertNotFalse($filename);
        try {
            file_put_contents($filename, $cms);
            $output = [];
            $exitCode = -1;
            exec('openssl cms -inform DER -in '.escapeshellarg($filename).' -cmsout -print 2>&1', $output, $exitCode);
            self::assertSame(0, $exitCode, implode("\n", $output));
            $decoded = implode("\n", $output);
            self::assertMatchesRegularExpression('/object:\\s*(?:id-smime-aa-signingCertificateV2|(?:undefined \\()?1\\.2\\.840\\.113549\\.1\\.9\\.16\\.2\\.47)\\b/', $decoded);
            self::assertStringNotContainsString('object: signingTime', $decoded);
            self::assertStringContainsString('object: contentType', $decoded);
            self::assertStringContainsString('object: messageDigest', $decoded);
        } finally {
            unlink($filename);
        }
    }

    public function test_cades_verifier_rejects_wrong_ess_certificate_hash_even_when_cms_signature_is_valid(): void
    {
        $help = [];
        exec('openssl cms -help 2>&1', $help);
        if (! str_contains(implode("\n", $help), '-cades')) {
            self::markTestSkipped('The installed OpenSSL/LibreSSL executable does not support cms -cades.');
        }

        $bundle = Pkcs12Fixture::load();
        $assembler = new DetachedCmsAssembler;
        $prepared = $assembler->prepare('payload', $bundle['cert'], profile: SignatureProfile::PadesBaselineB);
        $certificate = X509Certificate::fromPem($bundle['cert']);
        $correctHash = hash('sha256', $certificate->der, true);
        self::assertSame(1, substr_count($prepared->signedAttributes, $correctHash));

        // Change only the ESS certificate reference, then sign the changed attributes.
        // The CMS signature remains valid; certificate binding must fail separately.
        $wrongHash = str_repeat("\x00", 32);
        $altered = new PreparedDetachedCms(
            $prepared->certificatePem,
            str_replace($correctHash, $wrongHash, $prepared->signedAttributes),
            $prepared->digestAlgorithm,
            $prepared->signatureAlgorithm,
            $prepared->certificateChainPem,
        );
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
        $cms = $assembler->complete($altered, $provider->sign(new SigningPayload($altered->signedAttributes, $altered->digestAlgorithm)));

        $cmsFile = tempnam(sys_get_temp_dir(), 'pades-bad-ess-');
        $contentFile = tempnam(sys_get_temp_dir(), 'pades-content-');
        $certFile = tempnam(sys_get_temp_dir(), 'pades-cert-');
        self::assertNotFalse($cmsFile);
        self::assertNotFalse($contentFile);
        self::assertNotFalse($certFile);
        try {
            file_put_contents($cmsFile, $cms);
            file_put_contents($contentFile, 'payload');
            file_put_contents($certFile, $bundle['cert']);
            $verify = 'openssl cms -verify -binary -inform DER -in '.escapeshellarg($cmsFile)
                .' -content '.escapeshellarg($contentFile)
                .' -CAfile '.escapeshellarg($certFile).' -purpose any -out /dev/null';
            exec($verify.' 2>&1', $normalOutput, $normalExit);
            self::assertSame(0, $normalExit, implode("\n", $normalOutput));

            exec($verify.' -cades 2>&1', $cadesOutput, $cadesExit);
            self::assertNotSame(0, $cadesExit, 'CAdES verification accepted an incorrect ESS certificate reference.');
        } finally {
            unlink($cmsFile);
            unlink($contentFile);
            unlink($certFile);
        }
    }

    public function test_signature_policy_identifier_is_a_signed_attribute(): void
    {
        $bundle = Pkcs12Fixture::load();
        $policy = IcpBrasilPadesPolicy::AdRbV1_3->toIdentifier();
        $prepared = (new DetachedCmsAssembler)->prepare('payload', $bundle['cert'], profile: SignatureProfile::PadesBaselineB, signaturePolicy: $policy);

        $expected = Der::sequence(
            Der::objectIdentifier('1.2.840.113549.1.9.16.2.15')
            .Der::set(Der::sequence(
                Der::objectIdentifier('2.16.76.1.7.1.11.1.3')
                .Der::sequence(
                    Der::algorithmIdentifier('2.16.840.1.101.3.4.2.1', withNullParameters: false)
                    .Der::octetString((string) hex2bin('23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd'))
                )
                .Der::sequence(Der::sequence(
                    Der::objectIdentifier('1.2.840.113549.1.9.16.5.1')
                    .Der::tlv(0x16, 'http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der')
                ))
            ))
        );
        self::assertStringContainsString($expected, $prepared->signedAttributes);
    }

    public static function signaturePolicyCompletionCases(): iterable
    {
        yield 'AD-RB assemble without timestamp' => [IcpBrasilPadesPolicy::AdRbV1_3, false];
        yield 'AD-RT assemble without timestamp' => [IcpBrasilPadesPolicy::AdRtV1_3, true];
    }

    #[DataProvider('signaturePolicyCompletionCases')]
    public function test_assemble_requires_mandatory_policy_timestamp(
        IcpBrasilPadesPolicy $policy,
        bool $mustReject,
    ): void {
        $bundle = Pkcs12Fixture::load();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);

        if ($mustReject) {
            $this->expectException(SignProcessException::class);
            $this->expectExceptionMessage('requires a signature timestamp');
        }

        $cms = (new DetachedCmsAssembler)->assemble(
            'payload',
            $bundle['cert'],
            $provider,
            profile: SignatureProfile::PadesBaselineB,
            signaturePolicy: $policy->toIdentifier(),
        );

        if (! $mustReject) {
            self::assertTrue(Pkcs12Fixture::cmsVerifies($cms, 'payload'));
        }
    }

    #[DataProvider('signaturePolicyCompletionCases')]
    public function test_complete_requires_mandatory_policy_timestamp(
        IcpBrasilPadesPolicy $policy,
        bool $mustReject,
    ): void {
        $bundle = Pkcs12Fixture::load();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
        $assembler = new DetachedCmsAssembler;
        $prepared = $assembler->prepare('payload', $bundle['cert'], profile: SignatureProfile::PadesBaselineB, signaturePolicy: $policy->toIdentifier());
        $signature = $provider->sign(new SigningPayload($prepared->signedAttributes, $prepared->digestAlgorithm));

        if ($mustReject) {
            $this->expectException(SignProcessException::class);
            $this->expectExceptionMessage('requires a signature timestamp');
        }

        $cms = $assembler->complete($prepared, $signature);

        if (! $mustReject) {
            self::assertTrue(Pkcs12Fixture::cmsVerifies($cms, 'payload'));
        }
    }

    public function test_openssl_decodes_the_signature_policy_identifier(): void
    {
        $bundle = Pkcs12Fixture::load();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
        $cms = (new DetachedCmsAssembler)->assemble(
            'payload',
            $bundle['cert'],
            $provider,
            profile: SignatureProfile::PadesBaselineB,
            signaturePolicy: IcpBrasilPadesPolicy::AdRbV1_3->toIdentifier(),
        );
        $filename = tempnam(sys_get_temp_dir(), 'pades-policy-');
        self::assertNotFalse($filename);
        try {
            file_put_contents($filename, $cms);
            $output = [];
            $exitCode = -1;
            exec('openssl cms -inform DER -in '.escapeshellarg($filename).' -cmsout -print 2>&1', $output, $exitCode);
            self::assertSame(0, $exitCode, implode("\n", $output));
            $decoded = implode("\n", $output);
            self::assertMatchesRegularExpression('/object:\\s*(?:id-smime-aa-ets-sigPolicyId|1\\.2\\.840\\.113549\\.1\\.9\\.16\\.2\\.15)\\b/', $decoded);
            self::assertStringContainsString('2.16.76.1.7.1.11.1.3', $decoded);
        } finally {
            unlink($filename);
        }
    }

    public function test_signature_policy_is_rejected_for_the_basic_profile(): void
    {
        $bundle = Pkcs12Fixture::load();

        $this->expectException(SignProcessException::class);
        $this->expectExceptionMessage('requires a PAdES');

        (new DetachedCmsAssembler)->prepare('payload', $bundle['cert'], signaturePolicy: IcpBrasilPadesPolicy::AdRbV1_3->toIdentifier());
    }

    public function test_basic_profile_preserves_cms_signing_time(): void
    {
        $certificate = Pkcs12Fixture::load()['cert'];
        $attributes = (new DetachedCmsAssembler)->prepare('payload', $certificate)->signedAttributes;
        self::assertStringContainsString(Der::objectIdentifier('1.2.840.113549.1.9.5'), $attributes);
        self::assertStringNotContainsString(Der::objectIdentifier('1.2.840.113549.1.9.16.2.47'), $attributes);
    }

    public function test_assemble_throws_when_provider_returns_empty_signature(): void
    {
        $bundle = Pkcs12Fixture::load();
        $provider = new class implements SignatureProviderInterface
        {
            public function sign(SigningPayload $payload): SignatureValue
            {
                return new SignatureValue('');
            }
        };

        $this->expectException(SignProcessException::class);
        $this->expectExceptionMessage('Signature provider returned an empty signature.');

        (new DetachedCmsAssembler)->assemble('payload', $bundle['cert'], $provider);
    }

    public function test_assemble_supports_all_rsa_hash_algorithms(): void
    {
        $bundle = Pkcs12Fixture::load();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);

        foreach (HashAlgorithm::cases() as $algorithm) {
            $cms = (new DetachedCmsAssembler)->assemble('payload', $bundle['cert'], $provider, $algorithm);

            self::assertNotSame('', $cms);
        }
    }

    public function test_assemble_supports_all_ec_hash_algorithms(): void
    {
        $bundle = $this->selfSignedEc();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);

        foreach (HashAlgorithm::cases() as $algorithm) {
            $cms = (new DetachedCmsAssembler)->assemble('payload', $bundle['cert'], $provider, $algorithm);

            self::assertNotSame('', $cms);
        }
    }

    public function test_ecdsa_algorithm_identifier_omits_null_parameters(): void
    {
        $bundle = $this->selfSignedEc();
        $provider = new LocalPrivateKeySignatureProvider($bundle['pkey']);
        $cms = (new DetachedCmsAssembler)->assemble('payload', $bundle['cert'], $provider);
        $oid = Der::objectIdentifier('1.2.840.10045.4.3.2');

        self::assertStringContainsString(Der::sequence($oid), $cms);
        self::assertStringNotContainsString(Der::sequence($oid.Der::null()), $cms);
    }

    public function test_complete_includes_the_available_certificate_chain(): void
    {
        $signer = Pkcs12Fixture::load();
        $chainCertificate = $this->selfSignedEc()['cert'];
        $provider = new LocalPrivateKeySignatureProvider($signer['pkey']);
        $cms = (new DetachedCmsAssembler)->assemble(
            'payload',
            $signer['cert'],
            $provider,
            certificateChainPem: [$chainCertificate],
        );

        self::assertStringContainsString(X509Certificate::fromPem($chainCertificate)->der, $cms);
    }

    public function test_complete_rejects_a_prepared_algorithm_that_is_incompatible_with_the_certificate(): void
    {
        $bundle = Pkcs12Fixture::load();
        $prepared = (new DetachedCmsAssembler)->prepare('payload', $bundle['cert']);

        $this->expectException(SignProcessException::class);
        $this->expectExceptionMessage('is not compatible with the rsa certificate key');

        (new DetachedCmsAssembler)->complete(new PreparedDetachedCms(
            $prepared->certificatePem,
            $prepared->signedAttributes,
            $prepared->digestAlgorithm,
            SignatureAlgorithm::Ecdsa,
        ), new SignatureValue('signature'));
    }

    /**
     * @return array{cert: string, pkey: string}
     */
    private function selfSignedEc(): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        self::assertNotFalse($key);

        $csr = openssl_csr_new(['CN' => 'cms-ec-test'], $key, ['digest_alg' => 'sha256']);
        self::assertNotFalse($csr);

        $cert = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        self::assertNotFalse($cert);

        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $pkeyPem);

        return [
            'cert' => (string) $certPem,
            'pkey' => (string) $pkeyPem,
        ];
    }
}
