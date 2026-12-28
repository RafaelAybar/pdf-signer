<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\DTO\CertificateCredentialsDto;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateReason;
use SignerPHP\PdfSigner\Infrastructure\Legacy\LegacyFunctionOverrideState;
use SignerPHP\PdfSigner\Infrastructure\Legacy\OpenSslCertificateValidator;
use SignerPHP\PdfSigner\Infrastructure\Legacy\OpenSslPkcs12Reader;

final class OpenSslCertificateValidatorTest extends TestCase
{
    protected function tearDown(): void
    {
        LegacyFunctionOverrideState::$forceIsFileFalse = false;
        LegacyFunctionOverrideState::$forceFileGetContentsFalse = false;
        LegacyFunctionOverrideState::$forcePkcs12ReadFalse = false;
        LegacyFunctionOverrideState::$x509ParseResult = null;
    }

    public function test_validate_throws_when_file_does_not_exist(): void
    {
        $validator = new OpenSslCertificateValidator;

        $this->expectException(InvalidCertificateException::class);
        $validator->validate(new CertificateCredentialsDto('/path/that/does/not/exist.pfx', 'pwd'));
    }

    public function test_validate_throws_when_pkcs12_is_invalid(): void
    {
        $tmp = tempnam(sys_get_temp_dir(), 'cert');
        file_put_contents($tmp, 'not-a-certificate');

        try {
            $validator = new OpenSslCertificateValidator;

            $this->expectException(InvalidCertificateException::class);
            $validator->validate(new CertificateCredentialsDto($tmp, 'pwd'));
        } finally {
            @unlink($tmp);
        }
    }

    public function test_native_only_default_preserves_openssl_cipher_policy(): void
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, 'legacy')) {
            self::markTestSkipped('The native OpenSSL reader supports this fixture.');
        }

        $this->expectException(InvalidCertificateException::class);
        (new OpenSslCertificateValidator)->validate(CertificateCredentialsDto::fromContent($content, 'legacy'));
    }

    public function test_validate_reads_legacy_pkcs12_encryption(): void
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        $verified = (new OpenSslCertificateValidator(new OpenSslPkcs12Reader(true)))->validate(CertificateCredentialsDto::fromContent($content, 'legacy'));

        self::assertSame('SignerPHP legacy RC2 fixture', $verified->parsed['subject']['CN']);
        self::assertTrue(openssl_x509_check_private_key($verified->bundle['cert'], $verified->bundle['pkey']));
    }

    public function test_validate_rejects_incorrect_legacy_pkcs12_password(): void
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        $this->expectException(InvalidCertificateException::class);
        (new OpenSslCertificateValidator(new OpenSslPkcs12Reader(true)))->validate(CertificateCredentialsDto::fromContent($content, 'incorrect'));
    }

    public function test_validate_rejects_a_legacy_archive_with_a_tampered_mac(): void
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        // The final sequence of this fixture is the SHA-1 MacData. Flip the last
        // byte of the eight-byte MAC salt, not the encrypted certificate data.
        $macSaltOffset = strlen($content) - 5;
        $content[$macSaltOffset] = chr(ord($content[$macSaltOffset]) ^ 1);

        $this->expectException(InvalidCertificateException::class);
        (new OpenSslCertificateValidator(new OpenSslPkcs12Reader(true)))->validate(CertificateCredentialsDto::fromContent($content, 'legacy'));
    }

    public function test_validate_does_not_blame_legacy_encryption_for_a_wrong_password(): void
    {
        $path = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($path)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        try {
            (new OpenSslCertificateValidator)->validate(new CertificateCredentialsDto($path, 'wrong-password'));
            self::fail('Expected InvalidCertificateException.');
        } catch (InvalidCertificateException $exception) {
            self::assertStringStartsWith('Could not decode PKCS#12 certificate: error:', $exception->getMessage());
            self::assertStringNotContainsString('legacy', $exception->getMessage());
        }
    }

    public function test_validate_throws_when_certificate_file_read_fails(): void
    {
        $tmp = tempnam(sys_get_temp_dir(), 'cert');
        self::assertNotFalse($tmp);
        file_put_contents($tmp, 'dummy');
        LegacyFunctionOverrideState::$forceFileGetContentsFalse = true;

        try {
            $validator = new OpenSslCertificateValidator;

            $this->expectException(InvalidCertificateException::class);
            $this->expectExceptionMessage('Could not read certificate file');
            $validator->validate(new CertificateCredentialsDto($tmp, 'pwd'));
        } finally {
            @unlink($tmp);
        }
    }

    public function test_validate_throws_when_certificate_metadata_cannot_be_parsed(): void
    {
        $certPath = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($certPath)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        LegacyFunctionOverrideState::$x509ParseResult = false;

        $validator = new OpenSslCertificateValidator;
        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Could not parse certificate metadata.');
        $validator->validate(new CertificateCredentialsDto($certPath, '1234**'));
    }

    public function test_validate_throws_when_certificate_is_expired(): void
    {
        $certPath = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($certPath)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        LegacyFunctionOverrideState::$x509ParseResult = [
            'validTo_time_t' => time() - 3600,
        ];

        $validator = new OpenSslCertificateValidator;
        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Certificate has expired.');
        $validator->validate(new CertificateCredentialsDto($certPath, '1234**'));
    }

    public function test_validate_reports_typed_reasons(): void
    {
        $validator = new OpenSslCertificateValidator;
        self::assertSame(InvalidCertificateReason::Unreadable, $this->reasonFor(static fn () => $validator->validate(new CertificateCredentialsDto('/path/that/does/not/exist.pfx', 'pwd'))));

        $certPath = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($certPath)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        self::assertSame(InvalidCertificateReason::WrongPassword, $this->reasonFor(static fn () => $validator->validate(new CertificateCredentialsDto($certPath, 'wrong-password'))));

        LegacyFunctionOverrideState::$x509ParseResult = false;
        self::assertSame(InvalidCertificateReason::InvalidCertificate, $this->reasonFor(static fn () => $validator->validate(new CertificateCredentialsDto($certPath, '1234**'))));

        LegacyFunctionOverrideState::$x509ParseResult = ['validTo_time_t' => time() - 3600];
        self::assertSame(InvalidCertificateReason::Expired, $this->reasonFor(static fn () => $validator->validate(new CertificateCredentialsDto($certPath, '1234**'))));
    }

    /** @param callable(): mixed $validate */
    private function reasonFor(callable $validate): InvalidCertificateReason
    {
        try {
            $validate();
        } catch (InvalidCertificateException $exception) {
            return $exception->reason();
        }

        self::fail('Expected InvalidCertificateException.');
    }

    public function test_validate_returns_verified_certificate_for_valid_pkcs12(): void
    {
        $certPath = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($certPath)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        $validator = new OpenSslCertificateValidator;
        $verified = $validator->validate(new CertificateCredentialsDto($certPath, '1234**'));

        self::assertSame($certPath, $verified->credentials->certificatePath);
        self::assertArrayHasKey('validTo_time_t', $verified->parsed);
        self::assertIsArray($verified->bundle);
    }

    public function test_validate_accepts_pkcs12_content_without_file_path(): void
    {
        $certPath = __DIR__.'/../../exemplos/cert.pfx';
        if (! is_file($certPath)) {
            self::markTestSkipped('Test certificate exemplos/cert.pfx not found.');
        }

        $content = file_get_contents($certPath);
        self::assertIsString($content);

        $validator = new OpenSslCertificateValidator;
        $verified = $validator->validate(CertificateCredentialsDto::fromContent($content, '1234**'));

        self::assertNull($verified->credentials->certificatePath);
        self::assertSame($content, $verified->credentials->certificateContent);
        self::assertArrayHasKey('validTo_time_t', $verified->parsed);
    }
}
