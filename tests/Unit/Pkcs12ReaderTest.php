<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateException;
use SignerPHP\PdfSigner\Domain\Exception\InvalidCertificateReason;
use SignerPHP\PdfSigner\Presentation\Pkcs12Reader;
use SignerPHP\PdfSigner\Presentation\PresentationFunctionOverrideState;
use SignerPHP\PdfSigner\Presentation\Signer;

final class Pkcs12ReaderTest extends TestCase
{
    private const LEGACY_PASSWORD = 'legacy';

    protected function tearDown(): void
    {
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = false;
    }

    public function test_facade_builds_the_reader(): void
    {
        self::assertInstanceOf(Pkcs12Reader::class, Signer::pkcs12());
        self::assertInstanceOf(Pkcs12Reader::class, Signer::pkcs12(allowLegacyPkcs12: true));
    }

    public function test_read_is_native_only_by_default(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Legacy PKCS#12 compatibility is disabled');
        Signer::pkcs12()->read($content, self::LEGACY_PASSWORD);
    }

    public function test_read_accepts_legacy_archive_when_allowed(): void
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);

        $parsed = openssl_x509_parse($bundle['cert']);
        self::assertIsArray($parsed);
        self::assertSame('SignerPHP legacy RC2 fixture', $parsed['subject']['CN']);
        self::assertTrue(openssl_x509_check_private_key($bundle['cert'], $bundle['pkey']));
    }

    public function test_read_returns_an_empty_chain_for_an_archive_without_one(): void
    {
        $legacy = $this->legacyFixture();
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);

        $legacyBundle = $reader->read($legacy, self::LEGACY_PASSWORD);
        $nativeBundle = $reader->read($reader->normalize($legacy, self::LEGACY_PASSWORD), self::LEGACY_PASSWORD);

        self::assertSame([], $legacyBundle['extracerts']);
        self::assertArrayHasKey('extracerts', $nativeBundle);
        self::assertSame([], $nativeBundle['extracerts']);
    }

    public function test_read_points_to_the_legacy_guide(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('See docs/legacy-pkcs12.md for compatibility limits');
        Signer::pkcs12()->read($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_clears_errors_left_by_earlier_openssl_calls(): void
    {
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);
        $modern = $reader->normalize($this->legacyFixture(), self::LEGACY_PASSWORD);
        self::assertFalse(openssl_pkey_get_private('not a private key'));

        self::assertSame($modern, $reader->normalize($modern, self::LEGACY_PASSWORD));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_returns_natively_readable_archive_unchanged(): void
    {
        $bundle = Signer::pkcs12(allowLegacyPkcs12: true)->read($this->legacyFixture(), self::LEGACY_PASSWORD);
        $modern = '';
        self::assertTrue(openssl_pkcs12_export($bundle['cert'], $modern, $bundle['pkey'], 'modern'));

        self::assertSame($modern, Signer::pkcs12()->normalize($modern, 'modern'));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_reexports_legacy_archive_for_the_native_reader(): void
    {
        $legacy = $this->legacyFixture();
        $reader = Signer::pkcs12(allowLegacyPkcs12: true);

        $normalized = $reader->normalize($legacy, self::LEGACY_PASSWORD);

        self::assertNotSame($legacy, $normalized);
        $native = [];
        self::assertTrue(openssl_pkcs12_read($normalized, $native, self::LEGACY_PASSWORD));
        $original = $reader->read($legacy, self::LEGACY_PASSWORD);
        self::assertSame(openssl_x509_fingerprint($original['cert'], 'sha256'), openssl_x509_fingerprint($native['cert'], 'sha256'));
        self::assertTrue(openssl_x509_check_private_key($native['cert'], $native['pkey']));
        self::assertFalse(openssl_error_string());
    }

    public function test_normalize_does_not_reexport_when_legacy_is_not_allowed(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        Signer::pkcs12()->normalize($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_rejects_a_wrong_password(): void
    {
        $content = $this->legacyFixture();

        $this->expectException(InvalidCertificateException::class);
        Signer::pkcs12(allowLegacyPkcs12: true)->normalize($content, 'incorrect');
    }

    public function test_normalize_reports_a_failed_reexport(): void
    {
        $content = $this->legacyFixture();
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = true;

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('Could not re-export PKCS#12 certificate: unknown error');
        Signer::pkcs12(allowLegacyPkcs12: true)->normalize($content, self::LEGACY_PASSWORD);
    }

    public function test_normalize_keeps_the_certificate_chain(): void
    {
        $legacy = $this->legacyArchiveWithChain('chain-secret');

        $normalized = Signer::pkcs12(allowLegacyPkcs12: true)->normalize($legacy, 'chain-secret');

        $native = [];
        self::assertTrue(openssl_pkcs12_read($normalized, $native, 'chain-secret'));
        self::assertSame('SignerPHP chain leaf', openssl_x509_parse($native['cert'])['subject']['CN'] ?? null);
        $chain = array_map(
            static fn (string $certificate): ?string => openssl_x509_parse($certificate)['subject']['CN'] ?? null,
            $native['extracerts'] ?? [],
        );
        sort($chain);
        self::assertSame(['SignerPHP chain intermediate', 'SignerPHP chain root'], $chain);
    }

    public function test_read_rejects_an_archive_without_a_private_key(): void
    {
        $content = $this->incompleteArchive('-nokeys');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->read($content, 'incomplete');
    }

    public function test_read_rejects_an_archive_without_a_certificate(): void
    {
        $content = $this->incompleteArchive('-nocerts');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->read($content, 'incomplete');
    }

    public function test_normalize_rejects_a_natively_readable_archive_without_a_private_key(): void
    {
        $content = $this->incompleteArchive('-nokeys');

        $this->expectException(InvalidCertificateException::class);
        $this->expectExceptionMessage('must contain a certificate and its private key');
        Signer::pkcs12()->normalize($content, 'incomplete');
    }

    /** @param callable(self): string $archive */
    #[DataProvider('rejectedArchives')]
    public function test_reason_tells_why_an_archive_is_rejected(callable $archive, string $password, bool $allowLegacyPkcs12, InvalidCertificateReason $expected): void
    {
        $content = $archive($this);
        $reader = Signer::pkcs12($allowLegacyPkcs12);

        self::assertSame($expected, $this->reasonFor(static fn () => $reader->read($content, $password)));
        self::assertSame($expected, $this->reasonFor(static fn () => $reader->normalize($content, $password)));
    }

    /** @return iterable<string, array{callable(self): string, string, bool, InvalidCertificateReason}> */
    public static function rejectedArchives(): iterable
    {
        $modern = static fn (self $test): string => $test->modernArchive('modern');
        $legacy = static fn (self $test): string => $test->legacyFixture();
        $truncated = static fn (callable $archive): callable => static fn (self $test): string => substr($archive($test), 0, -40);
        $noMac = static fn (string $name): callable => static fn (): string => self::noMacFixture($name);
        $malformedKey = static fn (): string => (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/valid-mac-malformed-key.pfx');

        // These do not depend on the legacy policy.
        foreach (['legacy disabled' => false, 'legacy allowed' => true] as $policy => $allowLegacy) {
            yield "wrong password, modern archive, $policy" => [$modern, 'incorrect', $allowLegacy, InvalidCertificateReason::WrongPassword];
            yield "wrong password, legacy archive, $policy" => [$legacy, 'incorrect', $allowLegacy, InvalidCertificateReason::WrongPassword];
            yield "wrong password, no MAC, decrypts to invalid padding, $policy" => [$noMac('invalid-padding'), 'incorrect', $allowLegacy, InvalidCertificateReason::WrongPassword];
            yield "wrong password, no MAC, decrypts to valid padding, $policy" => [$noMac('valid-padding'), 'incorrect', $allowLegacy, InvalidCertificateReason::WrongPassword];

            yield "not a PKCS#12 archive, $policy" => [static fn (): string => 'not-a-pkcs12-archive', 'secret', $allowLegacy, InvalidCertificateReason::Unreadable];
            yield "empty content, $policy" => [static fn (): string => '', 'secret', $allowLegacy, InvalidCertificateReason::Unreadable];
            yield "truncated modern archive, $policy" => [$truncated($modern), 'modern', $allowLegacy, InvalidCertificateReason::Unreadable];
            yield "truncated archive without MAC, $policy" => [$truncated($noMac('valid-padding')), 'incorrect', $allowLegacy, InvalidCertificateReason::Unreadable];

            yield "right password, valid MAC, malformed key, $policy" => [$malformedKey, 'malformed', $allowLegacy, InvalidCertificateReason::Unreadable];
            yield "wrong password, valid MAC, malformed key, $policy" => [$malformedKey, 'incorrect', $allowLegacy, InvalidCertificateReason::WrongPassword];

            yield "missing private key, $policy" => [static fn (self $test): string => $test->incompleteArchive('-nokeys'), 'incomplete', $allowLegacy, InvalidCertificateReason::MissingCertificateOrKey];
            yield "missing certificate, $policy" => [static fn (self $test): string => $test->incompleteArchive('-nocerts'), 'incomplete', $allowLegacy, InvalidCertificateReason::MissingCertificateOrKey];
        }

        yield 'legacy archive, legacy disabled' => [$legacy, self::LEGACY_PASSWORD, false, InvalidCertificateReason::LegacyPkcs12Disabled];
        $longPassword = str_repeat('p', 40);
        yield 'legacy archive outside the supported profile' => [static fn (self $test): string => $test->legacyArchiveWithChain($longPassword), $longPassword, true, InvalidCertificateReason::UnsupportedLegacyPkcs12];
    }

    #[DataProvider('archivesWithoutMac')]
    public function test_accepts_the_right_password_for_an_archive_without_mac(string $name): void
    {
        if (OPENSSL_VERSION_NUMBER < 0x30000000) {
            self::markTestSkipped('OpenSSL before 3.0 does not read archives without a MAC.');
        }
        $content = self::noMacFixture($name);

        self::assertSame($content, Signer::pkcs12()->normalize($content, ''));
        $bundle = Signer::pkcs12()->read($content, '');
        self::assertTrue(openssl_x509_check_private_key($bundle['cert'], $bundle['pkey']));
    }

    /** @return iterable<string, array{string}> */
    public static function archivesWithoutMac(): iterable
    {
        yield 'invalid padding fixture' => ['invalid-padding'];
        yield 'valid padding fixture' => ['valid-padding'];
    }

    public function test_reason_tells_a_failed_reexport(): void
    {
        $legacy = $this->legacyFixture();
        PresentationFunctionOverrideState::$forcePkcs12ExportFalse = true;

        self::assertSame(InvalidCertificateReason::ExportFailed, $this->reasonFor(static fn () => Signer::pkcs12(allowLegacyPkcs12: true)->normalize($legacy, self::LEGACY_PASSWORD)));
    }

    public function test_reason_defaults_to_unknown_for_a_plain_exception(): void
    {
        self::assertSame(InvalidCertificateReason::Unknown, (new InvalidCertificateException('plain'))->reason());
    }

    /** @param callable(): mixed $read */
    private function reasonFor(callable $read): InvalidCertificateReason
    {
        try {
            $read();
        } catch (InvalidCertificateException $exception) {
            return $exception->reason();
        }

        self::fail('Expected InvalidCertificateException.');
    }

    /** @return array{cert: string, pkey: string} */
    private static function syntheticIdentity(): array
    {
        static $identity = null;
        if ($identity === null) {
            $config = ['digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
            $key = openssl_pkey_new($config);
            self::assertNotFalse($key);
            $request = openssl_csr_new(['commonName' => 'SignerPHP synthetic identity'], $key, $config);
            self::assertNotFalse($request);
            $certificate = openssl_csr_sign($request, null, $key, 1, $config);
            self::assertNotFalse($certificate);
            self::assertTrue(openssl_x509_export($certificate, $cert));
            self::assertTrue(openssl_pkey_export($key, $pkey));
            $identity = ['cert' => $cert, 'pkey' => $pkey];
        }

        return $identity;
    }

    private function modernArchive(string $password): string
    {
        $identity = self::syntheticIdentity();
        $modern = '';
        self::assertTrue(openssl_pkcs12_export($identity['cert'], $modern, $identity['pkey'], $password));

        return $modern;
    }

    /** Export a modern archive that holds only the certificate (-nokeys) or only the key (-nocerts). */
    private function incompleteArchive(string $option): string
    {
        $identity = self::syntheticIdentity();
        $directory = sys_get_temp_dir().'/signerphp-pkcs12-'.bin2hex(random_bytes(6));
        self::assertTrue(mkdir($directory, 0700));
        try {
            file_put_contents($directory.'/identity.pem', $identity['cert'].$identity['pkey']);
            $command = sprintf(
                'openssl pkcs12 -export %s -in %s -passout pass:incomplete -out %s 2>&1',
                $option,
                escapeshellarg($directory.'/identity.pem'),
                escapeshellarg($directory.'/incomplete.pfx'),
            );
            exec($command, $output, $exitCode);
            if ($exitCode !== 0) {
                self::markTestSkipped('Exporting an incomplete PKCS#12 archive requires the OpenSSL CLI.');
            }
            $content = (string) file_get_contents($directory.'/incomplete.pfx');
        } finally {
            array_map('unlink', glob($directory.'/*') ?: []);
            rmdir($directory);
        }

        $native = [];
        self::assertTrue(openssl_pkcs12_read($content, $native, 'incomplete'));

        return $content;
    }

    /**
     * Archives with an empty password and no MAC, named after the padding that the
     * password "incorrect" decrypts to. The salt is fixed, so the result never varies.
     */
    private static function noMacFixture(string $name): string
    {
        return (string) file_get_contents(__DIR__."/../Fixtures/pkcs12/no-mac-$name.pfx");
    }

    private function legacyFixture(): string
    {
        $content = (string) file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, self::LEGACY_PASSWORD)) {
            self::markTestSkipped('The native OpenSSL reader supports this legacy fixture.');
        }
        while (openssl_error_string() !== false) {
        }

        return $content;
    }

    private function legacyArchiveWithChain(string $password): string
    {
        $config = ['digest_alg' => 'sha256', 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
        $issuerCertificate = null;
        $issuerKey = null;
        $chain = [];
        foreach (['SignerPHP chain root', 'SignerPHP chain intermediate', 'SignerPHP chain leaf'] as $name) {
            $key = openssl_pkey_new($config);
            self::assertNotFalse($key);
            $request = openssl_csr_new(['commonName' => $name], $key, $config);
            self::assertNotFalse($request);
            $certificate = openssl_csr_sign($request, $issuerCertificate, $issuerKey ?? $key, 1, $config);
            self::assertNotFalse($certificate);
            $pem = '';
            self::assertTrue(openssl_x509_export($certificate, $pem));
            $chain[] = $pem;
            $issuerCertificate = $pem;
            $issuerKey = $key;
        }
        $leafKey = '';
        self::assertTrue(openssl_pkey_export($issuerKey, $leafKey));

        $directory = sys_get_temp_dir().'/signerphp-pkcs12-'.bin2hex(random_bytes(6));
        self::assertTrue(mkdir($directory, 0700));
        try {
            file_put_contents($directory.'/leaf.pem', $chain[2].$leafKey);
            file_put_contents($directory.'/chain.pem', $chain[1].$chain[0]);
            $command = sprintf(
                'openssl pkcs12 -export -legacy -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-RC2-40 -in %s -certfile %s -passout pass:%s -out %s 2>&1',
                escapeshellarg($directory.'/leaf.pem'),
                escapeshellarg($directory.'/chain.pem'),
                escapeshellarg($password),
                escapeshellarg($directory.'/legacy.pfx'),
            );
            exec($command, $output, $exitCode);
            if ($exitCode !== 0) {
                self::markTestSkipped('Generating a legacy PKCS#12 archive requires the OpenSSL 3+ CLI with the legacy provider.');
            }
            $content = (string) file_get_contents($directory.'/legacy.pfx');
        } finally {
            array_map('unlink', glob($directory.'/*') ?: []);
            rmdir($directory);
        }

        $bundle = [];
        if (openssl_pkcs12_read($content, $bundle, $password)) {
            self::markTestSkipped('The native OpenSSL reader supports this legacy archive.');
        }
        while (openssl_error_string() !== false) {
        }

        return $content;
    }
}
