<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\X509PathCertificate;

/**
 * DER decoding of the fields used by path validation, on hand-built certificates (the signature
 * value is irrelevant to decoding).
 */
final class X509PathCertificateTest extends TestCase
{
    public function test_decodes_the_path_validation_fields(): void
    {
        $certificate = X509PathCertificate::fromDer(self::certificate(extensions: [
            self::extension('2.5.29.19', Der::sequence("\x01\x01\xFF\x02\x01\x03"), critical: true),
            self::extension('2.5.29.15', "\x03\x02\x01\x06", critical: true),
            self::extension('2.5.29.14', Der::octetString('ski')),
            self::extension('2.5.29.35', Der::sequence("\xA2\x00\x80\x03aki")),
            self::extension('2.5.29.32', Der::sequence(''), critical: true),
            self::extension('2.999.7', Der::null(), critical: true),
            self::extension('1.2.3', Der::null(), critical: false, explicitFalse: true),
        ]));

        self::assertNotNull($certificate);
        self::assertSame(3, $certificate->version);
        self::assertTrue($certificate->isCa);
        self::assertSame(3, $certificate->pathLength);
        self::assertTrue($certificate->keyCertSign);
        self::assertSame('ski', $certificate->subjectKeyIdentifier);
        self::assertSame('aki', $certificate->authorityKeyIdentifier);
        self::assertSame(['2.999.7'], $certificate->unrecognizedCriticalExtensions);
        self::assertSame(gmmktime(0, 0, 0, 1, 1, 1999), $certificate->notBefore);
        self::assertSame(gmmktime(12, 30, 0, 6, 1, 2051), $certificate->notAfter);
        self::assertTrue($certificate->isSelfIssued());
        self::assertSame([], $certificate->unsupportedConstraints);
        self::assertSame('1.2.840.113549.1.1.11', $certificate->signatureAlgorithmOid);
        self::assertFalse($certificate->hasWeakSignatureAlgorithm());
        self::assertFalse($certificate->hasWeakPublicKey(), 'an unreadable key is left to the signature check');
    }

    public function test_flags_unenforced_constraints_even_when_not_critical(): void
    {
        $certificate = X509PathCertificate::fromDer(self::certificate(extensions: [
            self::extension('2.5.29.30', Der::sequence('')),
            self::extension('2.5.29.33', Der::sequence(''), critical: true),
            self::extension('2.5.29.36', Der::sequence('')),
            self::extension('2.5.29.54', "\x02\x01\x00", critical: true),
        ], signatureAlgorithm: '1.2.840.113549.1.1.5'));

        self::assertNotNull($certificate);
        self::assertSame(['nameConstraints', 'policyMappings', 'policyConstraints', 'inhibitAnyPolicy'], $certificate->unsupportedConstraints);
        self::assertSame([], $certificate->unrecognizedCriticalExtensions);
        self::assertTrue($certificate->hasWeakSignatureAlgorithm());
    }

    #[DataProvider('pssParameters')]
    public function test_judges_rsassa_pss_by_the_hash_algorithm_of_its_parameters(string $parameters, bool $weak): void
    {
        $certificate = X509PathCertificate::fromDer(self::certificate(
            outerAlgorithm: Der::sequence(Der::objectIdentifier('1.2.840.113549.1.1.10').$parameters),
        ));

        self::assertNotNull($certificate);
        self::assertSame('1.2.840.113549.1.1.10', $certificate->signatureAlgorithmOid);
        self::assertSame($parameters, $certificate->signatureAlgorithmParameters);
        self::assertSame($weak, $certificate->hasWeakSignatureAlgorithm());
    }

    /** @return array<string, array{0:string,1:bool}> */
    public static function pssParameters(): array
    {
        $hash = static fn (string $oid): string => Der::contextSpecific(0, Der::algorithmIdentifier($oid));
        $saltLength = Der::contextSpecific(2, "\x02\x01\x20");

        return [
            'SHA-256' => [Der::sequence($hash('2.16.840.1.101.3.4.2.1').$saltLength), false],
            'SHA-512' => [Der::sequence($hash('2.16.840.1.101.3.4.2.3')), false],
            'SHA-1 named' => [Der::sequence($hash('1.3.14.3.2.26')), true],
            'MD5' => [Der::sequence($hash('1.2.840.113549.2.5')), true],
            'MD2' => [Der::sequence($hash('1.2.840.113549.2.2')), true],
            'hashAlgorithm absent (SHA-1 default)' => [Der::sequence($saltLength), true],
            'all defaults' => [Der::sequence(''), true],
            'parameters absent' => ['', true],
            'parameters not a SEQUENCE' => [Der::null(), true],
            'bytes after the parameters' => [Der::sequence($hash('2.16.840.1.101.3.4.2.1')).Der::null(), true],
            'hashAlgorithm not an AlgorithmIdentifier' => [Der::sequence(Der::contextSpecific(0, Der::null())), true],
            'hashAlgorithm without OID' => [Der::sequence(Der::contextSpecific(0, Der::sequence(Der::null()))), true],
            'truncated hashAlgorithm' => [Der::sequence(Der::contextSpecific(0, "\x30\x05")), true],
        ];
    }

    public function test_defaults_when_extensions_are_absent_or_minimal(): void
    {
        $certificate = X509PathCertificate::fromDer(self::certificate(version: null, extensions: [
            self::extension('2.5.29.19', Der::sequence('')),
            self::extension('2.5.29.15', "\x03\x02\x07\x80"),
            self::extension('2.5.29.35', Der::sequence("\x81\x00")),
        ], issuer: 'Other'));

        self::assertNotNull($certificate);
        self::assertSame(1, $certificate->version);
        self::assertFalse($certificate->isCa);
        self::assertNull($certificate->pathLength);
        self::assertFalse($certificate->keyCertSign);
        self::assertNull($certificate->subjectKeyIdentifier);
        self::assertNull($certificate->authorityKeyIdentifier);
        self::assertFalse($certificate->isSelfIssued());
        self::assertSame('/CN=Test', $certificate->subjectName());
    }

    public function test_subject_name_falls_back_when_openssl_cannot_parse_the_certificate(): void
    {
        $certificate = new X509PathCertificate('', 'not a certificate', 3, '', '', '', 0, 0, null, null, null, null, null, []);

        self::assertSame('(unnamed certificate)', $certificate->subjectName());
    }

    /**
     * OpenSSL's subject hash is the first four bytes (little-endian) of SHA-1 over its canonical
     * name encoding, so matching it shows canonicalName() produces the same bytes as OpenSSL.
     */
    #[DataProvider('names')]
    public function test_canonical_name_matches_openssl_name_canonicalization(string $name): void
    {
        $der = self::certificate(subject: $name);
        $parsed = openssl_x509_parse("-----BEGIN CERTIFICATE-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END CERTIFICATE-----\n");
        self::assertIsArray($parsed);

        $hash = unpack('V', sha1(X509PathCertificate::canonicalName($name), true))[1];

        self::assertSame($parsed['hash'], sprintf('%08x', $hash));
    }

    /** @return array<string, array{string}> */
    public static function names(): array
    {
        return [
            'UTF8String with spacing and case' => [self::rdnSequence([[['2.5.4.3', 0x0C, "  Mixed \t Case\n  Name "]]])],
            'PrintableString' => [self::rdnSequence([[['2.5.4.6', 0x13, 'BR']], [['2.5.4.10', 0x13, 'Some  Org']]])],
            'TeletexString as Latin-1' => [self::rdnSequence([[['2.5.4.3', 0x14, "S\xC3O PAULO"]]])],
            'IA5String' => [self::rdnSequence([[['1.2.840.113549.1.9.1', 0x16, 'User@Example.COM']]])],
            'UniversalString' => [self::rdnSequence([[['2.5.4.3', 0x1C, (string) mb_convert_encoding('Ünï Code 😀', 'UTF-32BE', 'UTF-8')]]])],
            'BMPString' => [self::rdnSequence([[['2.5.4.3', 0x1E, (string) mb_convert_encoding('BMP  Ünï Ω', 'UTF-16BE', 'UTF-8')]]])],
            'non-ASCII letters keep their case' => [self::rdnSequence([[['2.5.4.3', 0x0C, 'ÉCOLE École']]])],
            'non-string value kept byte for byte' => [self::rdnSequence([[['2.5.4.3', 0x0C, 'A']], [['2.5.4.5', 0x12, ' 12  34 ']]])],
            'multi-valued RDN' => [self::rdnSequence([[['2.5.4.3', 0x0C, 'Zed'], ['2.5.4.10', 0x13, 'ACME']]])],
            'empty value' => [self::rdnSequence([[['2.5.4.3', 0x0C, '   ']]])],
        ];
    }

    public function test_canonical_name_equates_encodings_of_the_same_name(): void
    {
        $canonical = X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x0C, 'são paulo ca']]]));

        foreach ([
            self::rdnSequence([[['2.5.4.3', 0x14, "  S\xE3O   PAULO\tCA "]]]),
            self::rdnSequence([[['2.5.4.3', 0x1E, (string) mb_convert_encoding('São Paulo CA', 'UTF-16BE', 'UTF-8')]]]),
            self::rdnSequence([[['2.5.4.3', 0x1C, (string) mb_convert_encoding('SãO PAULO CA', 'UTF-32BE', 'UTF-8')]]]),
        ] as $name) {
            self::assertSame($canonical, X509PathCertificate::canonicalName($name));
        }

        self::assertNotSame($canonical, X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x0C, 'são paulo cb']]])));
        // OpenSSL cannot read VisibleString names, but its canonical form would treat them as text too.
        self::assertSame(
            X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x0C, 'visible']]])),
            X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x1A, ' Visible']]])),
        );
        // A BMPString surrogate pair is read as one code point.
        self::assertSame(
            X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x0C, '😀']]])),
            X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.3', 0x1E, "\xD8\x3D\xDE\x00"]]])),
        );
        self::assertNotSame($canonical, X509PathCertificate::canonicalName(self::rdnSequence([[['2.5.4.10', 0x0C, 'são paulo ca']]])));
    }

    /** @return array<string, array{string}> */
    public static function unreadableNames(): array
    {
        return [
            'not a SEQUENCE' => [Der::set('')],
            'trailing bytes' => [Der::sequence('')."\x00"],
            'RDN not a SET' => [Der::sequence(Der::sequence(''))],
            'attribute not a SEQUENCE' => [Der::sequence(Der::set(Der::set('')))],
            'attribute without OID' => [Der::sequence(Der::set(Der::sequence(Der::null().Der::null())))],
            'bytes after the value' => [Der::sequence(Der::set(Der::sequence(Der::objectIdentifier('2.5.4.3').Der::null().Der::null())))],
            'truncated element' => [Der::sequence("\x31\x05")],
            'odd-length BMPString' => [self::rdnSequence([[['2.5.4.3', 0x1E, "\x00A\x00"]]])],
            'UniversalString beyond U+10FFFF' => [self::rdnSequence([[['2.5.4.3', 0x1C, "\x00\x11\x00\x00"]]])],
            'lone surrogate in a BMPString' => [self::rdnSequence([[['2.5.4.3', 0x1E, "\xD8\x00"]]])],
            'invalid UTF-8' => [self::rdnSequence([[['2.5.4.3', 0x0C, "\xC3"]]])],
        ];
    }

    #[DataProvider('unreadableNames')]
    public function test_canonical_name_of_an_unreadable_name_only_matches_the_same_bytes(string $name): void
    {
        self::assertSame("\xFF".$name, X509PathCertificate::canonicalName($name));
    }

    #[DataProvider('malformedCertificates')]
    public function test_rejects_malformed_certificates(string $der): void
    {
        self::assertNull(X509PathCertificate::fromDer($der));
    }

    /** @return array<string, array{string}> */
    public static function malformedCertificates(): array
    {
        $valid = self::certificate();

        return [
            'empty' => [''],
            'not a sequence' => ["\x04\x00"],
            'trailing bytes' => [$valid."\x00"],
            'truncated' => [substr($valid, 0, -3)],
            'tbs not a sequence' => [Der::sequence(Der::octetString('x'))],
            'version 4 (unknown)' => [self::certificate(version: 3)],
            'empty version INTEGER' => [self::certificate(versionInteger: Der::tlv(0x02, ''))],
            'two-octet version' => [self::certificate(versionInteger: Der::tlv(0x02, "\x01\x02"))],
            'version not an INTEGER' => [self::certificate(versionInteger: Der::octetString("\x02"))],
            'serial not an integer' => [self::certificate(serial: Der::octetString("\x01"))],
            'bad UTCTime' => [self::certificate(notBefore: Der::tlv(0x17, '99010100000Z'))],
            'February 30 (no silent roll-over)' => [self::certificate(notBefore: Der::tlv(0x17, '250230000000Z'))],
            'hour 24' => [self::certificate(notAfter: Der::tlv(0x18, '20510601240000Z'))],
            'signature algorithm not a sequence' => [self::certificate(outerAlgorithm: Der::null())],
            'signature algorithm without OID' => [self::certificate(outerAlgorithm: Der::sequence(Der::null()))],
            'unknown time type' => [self::certificate(notAfter: Der::tlv(0x04, '20510601123000Z'))],
            'extension without OID' => [self::certificate(extensions: [Der::sequence(Der::octetString('x'))])],
            'extension value not an OCTET STRING' => [self::certificate(extensions: [Der::sequence(Der::objectIdentifier('2.5.29.15').Der::null())])],
            'keyUsage not a BIT STRING' => [self::certificate(extensions: [self::extension('2.5.29.15', Der::null())])],
            'malformed basicConstraints' => [self::certificate(extensions: [self::extension('2.5.29.19', "\x30\x05")])],
        ];
    }

    /**
     * @param  list<string>  $extensions
     */
    private static function certificate(
        ?int $version = 2,
        ?string $serial = null,
        ?string $notBefore = null,
        ?string $notAfter = null,
        array $extensions = [],
        string $issuer = 'Test',
        string $signatureAlgorithm = '1.2.840.113549.1.1.11',
        ?string $outerAlgorithm = null,
        ?string $subject = null,
        ?string $versionInteger = null,
    ): string {
        $name = static fn (string $cn): string => Der::sequence(Der::set(Der::sequence(Der::objectIdentifier('2.5.4.3').Der::tlv(0x0C, $cn))));
        $tbs = ($versionInteger !== null ? Der::contextSpecific(0, $versionInteger) : ($version !== null ? Der::contextSpecific(0, Der::tlv(0x02, chr($version))) : ''))
            .($serial ?? Der::tlv(0x02, "\x01"))
            .Der::algorithmIdentifier('1.2.840.113549.1.1.11')
            .$name($issuer)
            .Der::sequence(($notBefore ?? Der::tlv(0x17, '990101000000Z')).($notAfter ?? Der::tlv(0x18, '20510601123000.5Z')))
            .($subject ?? $name('Test'))
            .Der::sequence(Der::algorithmIdentifier('1.2.840.113549.1.1.1').Der::tlv(0x03, "\x00\x01"))
            .($extensions !== [] ? Der::contextSpecific(3, Der::sequence(implode('', $extensions))) : '');

        return Der::sequence(Der::sequence($tbs).($outerAlgorithm ?? Der::algorithmIdentifier($signatureAlgorithm)).Der::tlv(0x03, "\x00\x00"));
    }

    /**
     * @param  list<list<array{0:string,1:int,2:string}>>  $rdns  RDNs of OID, string tag, value
     */
    private static function rdnSequence(array $rdns): string
    {
        return Der::sequence(implode('', array_map(
            static fn (array $rdn): string => Der::set(implode('', array_map(
                static fn (array $attribute): string => Der::sequence(Der::objectIdentifier($attribute[0]).Der::tlv($attribute[1], $attribute[2])),
                $rdn,
            ))),
            $rdns,
        )));
    }

    private static function extension(string $oid, string $value, bool $critical = false, bool $explicitFalse = false): string
    {
        $flag = $critical ? "\x01\x01\xFF" : ($explicitFalse ? "\x01\x01\x00" : '');

        return Der::sequence(Der::objectIdentifier($oid).$flag.Der::octetString($value));
    }
}
