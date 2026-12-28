<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfCore\Buffer;
use SignerPHP\PdfCore\PdfDocument;
use SignerPHP\PdfCore\SignatureObject;
use SignerPHP\PdfSigner\Application\Contract\SignatureProviderInterface;
use SignerPHP\PdfSigner\Application\DTO\IcpBrasilPadesPolicy;
use SignerPHP\PdfSigner\Application\DTO\PdfContentDto;
use SignerPHP\PdfSigner\Application\DTO\SignaturePolicyIdentifierDto;
use SignerPHP\PdfSigner\Application\DTO\SignatureProfile;
use SignerPHP\PdfSigner\Application\DTO\SignatureValue;
use SignerPHP\PdfSigner\Application\DTO\SigningCertificateDto;
use SignerPHP\PdfSigner\Application\DTO\SigningContextDto;
use SignerPHP\PdfSigner\Application\DTO\SigningOptionsDto;
use SignerPHP\PdfSigner\Application\DTO\SigningPayload;
use SignerPHP\PdfSigner\Application\DTO\TimestampOptionsDto;
use SignerPHP\PdfSigner\Domain\Exception\SignProcessException;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\ChainAwarePkcs7SignerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\DocumentTimestampApplierInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\LongTermValidationApplierInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\Pkcs7SignerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\PolicyAwarePkcs7SignerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\ProfileAwarePkcs7SignerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\SignerCertificateRevocationCheckerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Contract\XrefContentResolverInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\SignatureHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\SignedBufferBuilder;

final class SignedBufferBuilderTest extends TestCase
{
    public function test_build_returns_original_buffer_when_signature_has_no_certificate(): void
    {
        $pdf = new PdfDocument;
        $pdf->setBufferFromString('%PDF-no-cert');

        $signature = SignatureHandler::new();
        $builder = new SignedBufferBuilder(
            new class implements XrefContentResolverInterface
            {
                public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
                {
                    return new Buffer('XREF');
                }
            },
            new class implements Pkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'AB';
                }
            },
        );

        $result = $builder->build($pdf, $signature, $this->makeContext(SignatureProfile::PdfBasic, null), $this->makeProvider());

        self::assertSame('%PDF-no-cert', $result->raw());
    }

    public function test_build_applies_timestamp_then_ltv_for_pades_lt(): void
    {
        $pdf = $this->makePdfDocumentForSigning();
        $signature = $this->makeSignatureHandlerWithCertificate();

        $calls = new class
        {
            public int $timestampCalls = 0;

            public int $ltvCalls = 0;
        };

        $builder = new SignedBufferBuilder(
            new class implements XrefContentResolverInterface
            {
                public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
                {
                    return new Buffer('XREF');
                }
            },
            new class implements ProfileAwarePkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return $this->sign($signableDocument, $signatureProvider, $certificatePem);
                }
            },
            new class($calls) implements DocumentTimestampApplierInterface
            {
                public function __construct(private object $calls) {}

                public function apply(string $signedPdfContent, TimestampOptionsDto $options): string
                {
                    $this->calls->timestampCalls++;

                    return $signedPdfContent.'|T';
                }
            },
            new class($calls) implements LongTermValidationApplierInterface
            {
                public function __construct(private object $calls) {}

                public function apply(string $signedPdfContent): string
                {
                    $this->calls->ltvCalls++;

                    return $signedPdfContent.'|LT';
                }
            },
        );

        $result = $builder->build($pdf, $signature, $this->makeContext(SignatureProfile::PadesBaselineLT, new TimestampOptionsDto('https://tsa.example')), $this->makeProvider());

        self::assertSame(1, $calls->timestampCalls);
        self::assertSame(1, $calls->ltvCalls);
        self::assertStringContainsString('|T|LT', $result->raw());
    }

    public function test_build_applies_second_timestamp_for_pades_lta(): void
    {
        $pdf = $this->makePdfDocumentForSigning();
        $signature = $this->makeSignatureHandlerWithCertificate();

        $calls = new class
        {
            public int $timestampCalls = 0;

            public int $ltvCalls = 0;
        };

        $builder = new SignedBufferBuilder(
            new class implements XrefContentResolverInterface
            {
                public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
                {
                    return new Buffer('XREF');
                }
            },
            new class implements ProfileAwarePkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return $this->sign($signableDocument, $signatureProvider, $certificatePem);
                }
            },
            new class($calls) implements DocumentTimestampApplierInterface
            {
                public function __construct(private object $calls) {}

                public function apply(string $signedPdfContent, TimestampOptionsDto $options): string
                {
                    $this->calls->timestampCalls++;

                    return $signedPdfContent.'|T';
                }
            },
            new class($calls) implements LongTermValidationApplierInterface
            {
                public function __construct(private object $calls) {}

                public function apply(string $signedPdfContent): string
                {
                    $this->calls->ltvCalls++;

                    return $signedPdfContent.'|LT';
                }
            },
        );

        $result = $builder->build($pdf, $signature, $this->makeContext(SignatureProfile::PadesBaselineLTA, new TimestampOptionsDto('https://tsa.example')), $this->makeProvider());

        self::assertSame(2, $calls->timestampCalls);
        self::assertSame(1, $calls->ltvCalls);
        self::assertStringContainsString('|T|LT|T', $result->raw());
    }

    public function test_basic_signing_preserves_legacy_pkcs7_signer_integration(): void
    {
        $builder = new SignedBufferBuilder(
            new class implements XrefContentResolverInterface
            {
                public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
                {
                    return new Buffer('XREF');
                }
            },
            new class implements Pkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }
            },
        );

        $result = $builder->build(
            $this->makePdfDocumentForSigning(),
            $this->makeSignatureHandlerWithCertificate(),
            $this->makeContext(SignatureProfile::PdfBasic, null),
            $this->makeProvider(),
        );

        self::assertStringContainsString('XREF', $result->raw());
    }

    public function test_pades_does_not_silently_use_a_profile_unaware_signer(): void
    {
        $builder = new SignedBufferBuilder(
            new class implements XrefContentResolverInterface
            {
                public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
                {
                    return new Buffer('XREF');
                }
            },
            new class implements Pkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }
            },
        );

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('PAdES signing requires a profile-aware CMS signer.');

        $builder->build(
            $this->makePdfDocumentForSigning(),
            $this->makeSignatureHandlerWithCertificate(),
            $this->makeContext(SignatureProfile::PadesBaselineB, null),
            $this->makeProvider(),
        );
    }

    private function makePdfDocumentForSigning(): PdfDocument
    {
        $pdf = new class extends PdfDocument
        {
            public function updateModifyDate(?\DateTime $date = null): bool
            {
                return true;
            }
        };
        $pdf->setBufferFromString('%PDF-base');

        return $pdf;
    }

    private function makeSignatureHandlerWithCertificate(): SignatureHandler
    {
        return new class extends SignatureHandler
        {
            public function hasCertificate(): bool
            {
                return true;
            }

            public function generateSignatureInDocument(): SignatureObject
            {
                return new SignatureObject(42);
            }
        };
    }

    public function test_build_passes_the_signature_policy_to_a_policy_aware_signer(): void
    {
        $captured = new class
        {
            public ?SignaturePolicyIdentifierDto $policy = null;

            public ?TimestampOptionsDto $signatureTimestamp = null;
        };

        $builder = new SignedBufferBuilder(
            $this->xrefResolver(),
            new class($captured) implements PolicyAwarePkcs7SignerInterface
            {
                public function __construct(private object $captured) {}

                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return 'ABCD';
                }

                public function signWithPolicy(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile, SignaturePolicyIdentifierDto $signaturePolicy, ?TimestampOptionsDto $signatureTimestamp = null): string
                {
                    $this->captured->policy = $signaturePolicy;
                    $this->captured->signatureTimestamp = $signatureTimestamp;

                    return 'ABCD';
                }
            },
            new class implements DocumentTimestampApplierInterface
            {
                public function apply(string $signedPdfContent, TimestampOptionsDto $options): string
                {
                    return $signedPdfContent;
                }
            },
        );

        $policy = IcpBrasilPadesPolicy::AdRtV1_3->toIdentifier();
        $tsa = new TimestampOptionsDto('https://tsa.example');
        $builder->build($this->makePdfDocumentForSigning(), $this->makeSignatureHandlerWithCertificate(), $this->makeContext(SignatureProfile::PadesBaselineB, $tsa, $policy), $this->makeProvider());

        self::assertSame($policy, $captured->policy);
        self::assertSame($tsa, $captured->signatureTimestamp, 'the TSA options reach the CMS signer for the signature timestamp');
    }

    public function test_build_rejects_a_signature_policy_without_a_policy_aware_signer(): void
    {
        $builder = new SignedBufferBuilder(
            $this->xrefResolver(),
            new class implements ProfileAwarePkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return 'ABCD';
                }
            },
        );

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('policy-aware CMS signer');

        $builder->build(
            $this->makePdfDocumentForSigning(),
            $this->makeSignatureHandlerWithCertificate(),
            $this->makeContext(SignatureProfile::PadesBaselineB, null, IcpBrasilPadesPolicy::AdRbV1_3->toIdentifier()),
            $this->makeProvider(),
        );
    }

    public function test_build_refuses_lt_signing_when_the_signer_certificate_is_revoked(): void
    {
        $calls = new class
        {
            public int $checks = 0;

            public int $signatures = 0;
        };

        $builder = new SignedBufferBuilder(
            $this->xrefResolver(),
            new class($calls) implements ProfileAwarePkcs7SignerInterface
            {
                public function __construct(private object $calls) {}

                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    $this->calls->signatures++;

                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return $this->sign($signableDocument, $signatureProvider, $certificatePem);
                }
            },
            revocationChecker: new class($calls) implements SignerCertificateRevocationCheckerInterface
            {
                public function __construct(private object $calls) {}

                public function assertNotRevoked(string $certificatePem, array $chainPem): void
                {
                    $this->calls->checks++;

                    throw new SignProcessException('The signing certificate "Signer" is revoked.');
                }
            },
        );

        try {
            $builder->build(
                $this->makePdfDocumentForSigning(),
                $this->makeSignatureHandlerWithCertificate(),
                $this->makeContext(SignatureProfile::PadesBaselineLT, new TimestampOptionsDto('https://tsa.example')),
                $this->makeProvider(),
            );
            self::fail('LT signing with a revoked certificate must fail.');
        } catch (SignProcessException $exception) {
            self::assertStringContainsString('is revoked', $exception->getMessage());
        }

        self::assertSame(1, $calls->checks);
        self::assertSame(0, $calls->signatures, 'nothing must be signed once the certificate is known to be revoked');
    }

    public function test_build_does_not_query_revocation_for_baseline_b(): void
    {
        $calls = new class
        {
            public int $checks = 0;
        };

        $builder = new SignedBufferBuilder(
            $this->xrefResolver(),
            new class implements ProfileAwarePkcs7SignerInterface
            {
                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    return 'ABCD';
                }
            },
            revocationChecker: new class($calls) implements SignerCertificateRevocationCheckerInterface
            {
                public function __construct(private object $calls) {}

                public function assertNotRevoked(string $certificatePem, array $chainPem): void
                {
                    $this->calls->checks++;
                }
            },
        );

        $builder->build($this->makePdfDocumentForSigning(), $this->makeSignatureHandlerWithCertificate(), $this->makeContext(SignatureProfile::PadesBaselineB, null), $this->makeProvider());

        self::assertSame(0, $calls->checks);
    }

    public function test_build_passes_the_certificate_chain_to_a_chain_aware_signer(): void
    {
        $captured = new class
        {
            /** @var list<string>|null */
            public ?array $chain = null;

            public ?SignaturePolicyIdentifierDto $policy = null;

            public ?TimestampOptionsDto $signatureTimestamp = null;

            public bool $usedProfileOnly = false;
        };

        $builder = new SignedBufferBuilder(
            $this->xrefResolver(),
            new class($captured) implements ChainAwarePkcs7SignerInterface
            {
                public function __construct(private object $captured) {}

                public function sign(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem): string
                {
                    return 'ABCD';
                }

                public function signWithProfile(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile): string
                {
                    $this->captured->usedProfileOnly = true;

                    return 'ABCD';
                }

                public function signWithPolicy(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile, SignaturePolicyIdentifierDto $signaturePolicy, ?TimestampOptionsDto $signatureTimestamp = null): string
                {
                    return $this->signWithChain($signableDocument, $signatureProvider, $certificatePem, $profile, [], $signaturePolicy, $signatureTimestamp);
                }

                public function signWithChain(Buffer $signableDocument, SignatureProviderInterface $signatureProvider, string $certificatePem, SignatureProfile $profile, array $certificateChainPem, ?SignaturePolicyIdentifierDto $signaturePolicy = null, ?TimestampOptionsDto $signatureTimestamp = null): string
                {
                    $this->captured->chain = $certificateChainPem;
                    $this->captured->policy = $signaturePolicy;
                    $this->captured->signatureTimestamp = $signatureTimestamp;

                    return 'ABCD';
                }
            },
            new class implements DocumentTimestampApplierInterface
            {
                public function apply(string $signedPdfContent, TimestampOptionsDto $options): string
                {
                    return $signedPdfContent;
                }
            },
        );

        $builder->build($this->makePdfDocumentForSigning(), $this->makeSignatureHandlerWithCertificate(), $this->makeContext(SignatureProfile::PadesBaselineB, null, chainPem: ['INTERMEDIATE', 'ROOT']), $this->makeProvider());
        self::assertSame(['INTERMEDIATE', 'ROOT'], $captured->chain);
        self::assertNull($captured->policy);
        self::assertFalse($captured->usedProfileOnly);

        $policy = IcpBrasilPadesPolicy::AdRtV1_3->toIdentifier();
        $tsa = new TimestampOptionsDto('https://tsa.example');
        $builder->build($this->makePdfDocumentForSigning(), $this->makeSignatureHandlerWithCertificate(), $this->makeContext(SignatureProfile::PadesBaselineB, $tsa, $policy, ['INTERMEDIATE']), $this->makeProvider());
        self::assertSame(['INTERMEDIATE'], $captured->chain, 'an ICP-Brasil policy signature still embeds the chain');
        self::assertSame($policy, $captured->policy);
        self::assertSame($tsa, $captured->signatureTimestamp);

        $captured->chain = null;
        $builder->build($this->makePdfDocumentForSigning(), $this->makeSignatureHandlerWithCertificate(), $this->makeContext(SignatureProfile::PadesBaselineB, null), $this->makeProvider());
        self::assertNull($captured->chain, 'without a chain the profile-only path is kept');
        self::assertTrue($captured->usedProfileOnly);
    }

    private function xrefResolver(): XrefContentResolverInterface
    {
        return new class implements XrefContentResolverInterface
        {
            public function resolve(PdfDocument $pdfDocument, array $objectOffsets, int $xrefOffset): Buffer
            {
                return new Buffer('XREF');
            }
        };
    }

    /**
     * @param  list<string>  $chainPem
     */
    private function makeContext(SignatureProfile $profile, ?TimestampOptionsDto $timestamp, ?SignaturePolicyIdentifierDto $signaturePolicy = null, array $chainPem = []): SigningContextDto
    {
        return new SigningContextDto(
            pdf: new PdfContentDto('%PDF'),
            options: new SigningOptionsDto(
                timestamp: $timestamp,
                signatureProfile: $profile,
                signaturePolicy: $signaturePolicy,
            ),
            certificate: new SigningCertificateDto('', $chainPem),
        );
    }

    private function makeProvider(): SignatureProviderInterface
    {
        return new class implements SignatureProviderInterface
        {
            public function sign(SigningPayload $payload): SignatureValue
            {
                return new SignatureValue('AB');
            }
        };
    }
}
