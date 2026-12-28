<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12ImportBudget;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12MacVerifier;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Asn1Node;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;

final class Pkcs12MacVerifierTest extends TestCase
{
    private function authenticate(Pkcs12MacVerifier $verifier, string $content, string $password): ?string
    {
        return $verifier->authenticate($content, $password, new Pkcs12ImportBudget);
    }

    private function fixture(): string
    {
        $content = file_get_contents(__DIR__.'/../Fixtures/pkcs12/legacy-rc2-40.pfx');
        self::assertIsString($content);

        return $content;
    }

    public function test_verifies_original_authenticated_safe_and_password(): void
    {
        $verifier = new Pkcs12MacVerifier;
        self::assertNotNull($this->authenticate($verifier, $this->fixture(), 'legacy'));
        self::assertNull($this->authenticate($verifier, $this->fixture(), 'wrong'));
        self::assertNull($this->authenticate($verifier, $this->fixture(), "legacy\0suffix"));
    }

    public function test_rejects_tampered_authenticated_safe(): void
    {
        $parts = Asn1Node::readExact($this->fixture())->children();
        $authSafe = $parts[1]->children();
        $data = $authSafe[1]->child(0)->octets();
        $data[100] = chr(ord($data[100]) ^ 1);
        $tampered = Der::sequence($parts[0]->encoded
            .Der::sequence($authSafe[0]->encoded.Der::contextSpecific(0, Der::octetString($data)))
            .$parts[2]->encoded);

        self::assertNull($this->authenticate(new Pkcs12MacVerifier, $tampered, 'legacy'));
    }

    public function test_rejects_missing_mac_and_excessive_iterations(): void
    {
        $parts = Asn1Node::readExact($this->fixture())->children();
        $verifier = new Pkcs12MacVerifier;
        self::assertNull($this->authenticate($verifier, Der::sequence($parts[0]->encoded.$parts[1]->encoded), 'legacy'));

        $mac = $parts[2]->children();
        $excessive = Der::sequence($parts[0]->encoded.$parts[1]->encoded
            .Der::sequence($mac[0]->encoded.$mac[1]->encoded.Der::tlv(Asn1Node::TAG_INTEGER, "\x7f\xff\xff\xff")));
        self::assertNull($this->authenticate($verifier, $excessive, 'legacy'));
    }

    #[DataProvider('malformedEnvelopeParts')]
    public function test_rejects_malformed_mac_envelopes(string $authSafe, string $mac): void
    {
        $archive = Der::sequence(Der::tlv(Asn1Node::TAG_INTEGER, "\x03").$authSafe.$mac);

        self::assertNull($this->authenticate(new Pkcs12MacVerifier, $archive, 'legacy'));
    }

    /** @return array<string, array{string, string}> */
    public static function malformedEnvelopeParts(): array
    {
        $dataOid = Der::objectIdentifier('1.2.840.113549.1.7.1');
        $authSafe = Der::sequence($dataOid.Der::contextSpecific(0, Der::octetString(Der::sequence(''))));
        $algorithm = Der::algorithmIdentifier('1.3.14.3.2.26');
        $digest = Der::sequence($algorithm.Der::octetString(str_repeat("\x00", 20)));
        $salt = Der::octetString('salt');
        $mac = Der::sequence($digest.$salt);

        return [
            'wrong AuthenticatedSafe content type' => [Der::sequence(Der::objectIdentifier('1.2.840.113549.1.7.2').Der::contextSpecific(0, Der::octetString(''))), $mac],
            'invalid explicit octet wrapper' => [Der::sequence($dataOid.Der::contextSpecific(0, Der::sequence(''))), $mac],
            'missing MAC salt' => [$authSafe, Der::sequence($digest)],
            'invalid DigestInfo' => [$authSafe, Der::sequence(Der::sequence($algorithm).$salt)],
            'unexpected algorithm parameters' => [$authSafe, Der::sequence(Der::sequence(Der::sequence(Der::objectIdentifier('1.3.14.3.2.26').Der::octetString('bad')).Der::octetString('')).$salt)],
            'unsupported digest algorithm' => [$authSafe, Der::sequence(Der::sequence(Der::algorithmIdentifier('1.2.840.113549.2.5').Der::octetString('')).$salt)],
            'empty salt' => [$authSafe, Der::sequence($digest.Der::octetString(''))],
            'salt longer than hash block' => [$authSafe, Der::sequence($digest.Der::octetString(str_repeat('a', 65)))],
        ];
    }

    public function test_rejects_unsupported_password_encodings_and_malformed_archives(): void
    {
        $verifier = new Pkcs12MacVerifier;
        self::assertNull($this->authenticate($verifier, $this->fixture(), str_repeat('a', 32)));
        self::assertNull($this->authenticate($verifier, $this->fixture(), "leg\xC3\xA1cy"));
        self::assertNull($this->authenticate($verifier, 'invalid', 'legacy'));
    }
}
