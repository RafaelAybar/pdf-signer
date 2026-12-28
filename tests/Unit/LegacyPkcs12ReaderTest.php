<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use phpseclib4\Crypt\Hash;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Legacy\LegacyPkcs12Reader;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12ImportBudget;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12MacVerifier;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Asn1Node;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;

final class LegacyPkcs12ReaderTest extends TestCase
{
    private function fixture(): string
    {
        $content = file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        self::assertIsString($content);

        return $content;
    }

    public function test_legacy_decoder_directly_imports_an_authenticated_key_and_certificate(): void
    {
        $bundle = (new LegacyPkcs12Reader)->read($this->fixture(), 'legacy');
        self::assertNotNull($bundle);
        self::assertTrue(openssl_x509_check_private_key($bundle['cert'], $bundle['pkey']));
        self::assertSame('SignerPHP legacy RC2 fixture', openssl_x509_parse($bundle['cert'])['subject']['CN']);
    }

    public function test_legacy_decoder_rejects_missing_authentication_and_oversized_inputs(): void
    {
        $reader = new LegacyPkcs12Reader;
        self::assertNull($reader->read($this->fixture(), 'wrong'));
        self::assertNull($reader->read(str_repeat('a', Pkcs12ImportBudget::MAX_ARCHIVE_BYTES + 1), 'legacy'));
    }

    #[DataProvider('malformedSafeContents')]
    public function test_rejects_authenticated_malformed_or_unsupported_safe_contents(string $safe): void
    {
        $archive = $this->withAuthenticatedSafe(Der::sequence($safe));

        self::assertNotNull((new Pkcs12MacVerifier)->authenticate($archive, 'legacy', new Pkcs12ImportBudget));
        self::assertNull((new LegacyPkcs12Reader)->read($archive, 'legacy'));
    }

    /** @return array<string, array{string}> */
    public static function malformedSafeContents(): array
    {
        $data = Der::objectIdentifier('1.2.840.113549.1.7.1');
        $encryptedData = Der::objectIdentifier('1.2.840.113549.1.7.6');
        $keyBag = Der::objectIdentifier('1.2.840.113549.1.12.10.1.2');
        $certBag = Der::objectIdentifier('1.2.840.113549.1.12.10.1.3');
        $pbe = Der::objectIdentifier('1.2.840.113549.1.12.1.6');
        $zero = Der::tlv(Asn1Node::TAG_INTEGER, "\x00");
        $safe = static fn (string $oid, string $value): string => Der::sequence($oid.Der::contextSpecific(0, $value));
        $bag = static fn (string $oid, string $value): string => Der::sequence($oid.Der::contextSpecific(0, $value));
        $dataSafe = static fn (string $bags): string => $safe($data, Der::octetString(Der::sequence($bags)));
        $encryptedSafe = static fn (string $info): string => $safe($encryptedData, Der::sequence($zero.Der::sequence($info)));

        return [
            'unsupported content type' => [$safe(Der::objectIdentifier('1.2.840.113549.1.7.2'), Der::sequence(''))],
            'missing ContentInfo value' => [Der::sequence($data)],
            'ambiguous explicit wrapper' => [$safe($data, Der::octetString('').Der::octetString(''))],
            'data without octet string' => [$safe($data, Der::sequence(''))],
            'encrypted data version not supported' => [$safe($encryptedData, Der::sequence(Der::tlv(Asn1Node::TAG_INTEGER, "\x01").Der::sequence('')))],
            'missing encrypted content' => [$encryptedSafe($data.Der::sequence($pbe))],
            'missing PBE parameters' => [$encryptedSafe($data.Der::sequence($pbe).Der::contextSpecific(0, '12345678', false))],
            'unsupported PBE algorithm' => [$encryptedSafe($data.Der::sequence(Der::objectIdentifier('1.2.840.113549.1.5.13').Der::sequence('')).Der::contextSpecific(0, '12345678', false))],
            'incomplete PBE parameters' => [$encryptedSafe($data.Der::sequence($pbe.Der::sequence(Der::octetString('salt'))).Der::contextSpecific(0, '12345678', false))],
            'invalid ciphertext length' => [$encryptedSafe($data.Der::sequence($pbe.Der::sequence(Der::octetString('salt').Der::tlv(Asn1Node::TAG_INTEGER, "\x01"))).Der::contextSpecific(0, '123', false))],
            'bag missing value' => [$dataSafe(Der::sequence($keyBag))],
            'nested safe contents bag' => [$dataSafe($bag(Der::objectIdentifier('1.2.840.113549.1.12.10.1.6'), Der::sequence('')))],
            'incomplete shrouded private key' => [$dataSafe($bag($keyBag, Der::sequence('')))],
            'unsupported certificate bag' => [$dataSafe($bag($certBag, Der::sequence(Der::objectIdentifier('1.2.840.113549.1.9.22.2').Der::contextSpecific(0, Der::octetString('')))))],
            'empty safe' => [$dataSafe('')],
            'too many safes' => [str_repeat($dataSafe(''), 9)],
        ];
    }

    public function test_rejects_duplicate_private_keys_and_excessive_bag_count(): void
    {
        $fixture = $this->fixture();
        $auth = (new Pkcs12MacVerifier)->authenticate($fixture, 'legacy', new Pkcs12ImportBudget);
        self::assertNotNull($auth);
        $safes = Asn1Node::readExact($auth)->children();
        $keyBags = $safes[1]->child(1)->child(0)->octets();
        $keyBag = Asn1Node::readExact($keyBags)->child(0)->encoded;
        $dataSafe = static fn (string $bags): string => Der::sequence(Der::objectIdentifier('1.2.840.113549.1.7.1')
            .Der::contextSpecific(0, Der::octetString(Der::sequence($bags))));

        $reader = new LegacyPkcs12Reader;
        $bundle = $reader->read($fixture, 'legacy');
        self::assertNotNull($bundle);
        $certDer = base64_decode(str_replace(['-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----', "\n", "\r"], '', $bundle['cert']), true);
        self::assertIsString($certDer);
        $certBag = Der::sequence(Der::objectIdentifier('1.2.840.113549.1.12.10.1.3').Der::contextSpecific(0,
            Der::sequence(Der::objectIdentifier('1.2.840.113549.1.9.22.1').Der::contextSpecific(0, Der::octetString($certDer))),
        ));

        foreach ([$keyBag.$keyBag.$certBag, $keyBag.str_repeat($certBag, 32)] as $bags) {
            $archive = $this->withAuthenticatedSafe(Der::sequence($dataSafe($bags)));
            self::assertNotNull((new Pkcs12MacVerifier)->authenticate($archive, 'legacy', new Pkcs12ImportBudget));
            self::assertNull($reader->read($archive, 'legacy'));
        }

        $archive = $this->withAuthenticatedSafe(Der::sequence($dataSafe($keyBag.$certBag)));
        self::assertNotNull($reader->read($archive, 'legacy'));
    }

    private function withAuthenticatedSafe(string $auth): string
    {
        $hash = new Hash('sha1');
        $salt = 'test-salt';
        $hash->setPassword('legacy', $salt, 1);
        $mac = Der::sequence(Der::sequence(Der::algorithmIdentifier('1.3.14.3.2.26')
            .Der::octetString($hash->hash($auth))).Der::octetString($salt));

        return Der::sequence(Der::tlv(Asn1Node::TAG_INTEGER, "\x03")
            .Der::sequence(Der::objectIdentifier('1.2.840.113549.1.7.1')
                .Der::contextSpecific(0, Der::octetString($auth))).$mac);
    }
}
