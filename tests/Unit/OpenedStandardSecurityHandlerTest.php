<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Domain\Exception\ProtectionProcessException;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes128StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes256StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\OpenedStandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfDictionaryNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfRawNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfStringNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\StandardSecurityPrimitives;

final class OpenedStandardSecurityHandlerTest extends TestCase
{
    private const ID = '0123456789abcdef';

    public function test_round_trips_with_the_handlers_that_create_encryption(): void
    {
        $handlers = [
            'AES-256' => new Aes256StandardSecurityHandler('user', 'owner', -4, true),
            'AES-128' => new Aes128StandardSecurityHandler('user', 'owner', -4, true, self::ID),
        ];
        foreach ($handlers as $name => $creator) {
            foreach (['user', 'owner'] as $password) {
                $opened = OpenedStandardSecurityHandler::open($creator->encryptionDictionary(), self::ID, $password);
                $cipher = $creator->encrypt('payload', 12, 0);

                self::assertSame('payload', $opened->decrypt($cipher, 12, 0), "$name / $password");
                self::assertSame('payload', $opened->decrypt($opened->encrypt('payload', 12, 0), 12, 0), "$name / $password");
                self::assertEquals($creator->encryptionDictionary(), $opened->encryptionDictionary());
                self::assertTrue($opened->encryptMetadata);
            }
        }

        $opened = OpenedStandardSecurityHandler::open((new Aes128StandardSecurityHandler('', 'owner', -4, false, self::ID))->encryptionDictionary(), self::ID, '');
        self::assertFalse($opened->encryptMetadata);
        self::assertSame('1.4', $opened->minimumPdfVersion());
        self::assertNull($opened->adobeExtensionLevel());
    }

    public function test_rejects_aes_data_that_cannot_be_decrypted(): void
    {
        $opened = OpenedStandardSecurityHandler::open((new Aes256StandardSecurityHandler('', 'owner', -4, true))->encryptionDictionary(), self::ID, '');

        try {
            $opened->decrypt('too short', 3, 0);
            self::fail('short data accepted');
        } catch (ProtectionProcessException $exception) {
            self::assertStringContainsString('invalid length', $exception->getMessage());
        }

        // One block after the IV: "payload" plus nine 0x09 padding bytes. Flipping the IV byte that is
        // XOR-ed into the last plain byte turns that padding byte into 0x00, which is never valid.
        $cipher = $opened->encrypt('payload', 3, 0);
        self::assertSame(32, strlen($cipher));
        $cipher[15] = chr(ord($cipher[15]) ^ 0x09);

        $this->expectException(ProtectionProcessException::class);
        $this->expectExceptionMessage('Could not decrypt data of object 3.');

        $opened->decrypt($cipher, 3, 0);
    }

    /**
     * @return iterable<string, array{0: PdfDictionaryNode, 1: string}>
     */
    public static function unsupported(): iterable
    {
        $aes128 = static fn (): PdfDictionaryNode => (new Aes128StandardSecurityHandler('', 'owner', -4, true, self::ID))->encryptionDictionary();
        $aes256 = static fn (): PdfDictionaryNode => (new Aes256StandardSecurityHandler('', 'owner', -4, true))->encryptionDictionary();

        yield 'public-key handler' => [$aes256()->set('Filter', new PdfRawNode('/Adobe.PubSec')), 'Only the standard security handler'];
        yield 'revision 5' => [$aes256()->set('R', new PdfRawNode('5')), 'Unsupported PDF encryption (/V 5 /R 5)'];
        yield 'short /U' => [$aes256()->set('U', new PdfStringNode('short')), 'Malformed AES-256 encryption dictionary'];
        yield 'missing /UE' => [self::without($aes256(), 'UE'), 'Encryption dictionary has no /UE string'];
        yield 'identity crypt filter' => [$aes128()->set('StmF', new PdfRawNode('/Identity'))->set('StrF', new PdfRawNode('/Identity')), 'identity stream and string crypt filters'];
        yield 'different crypt filters' => [$aes128()->set('StrF', new PdfRawNode('/Identity')), 'different or identity'];
        yield 'unknown crypt filter method' => [$aes128()->set('CF', new PdfDictionaryNode([['StdCF', new PdfDictionaryNode([['CFM', new PdfRawNode('/None')]])]])), 'Unsupported crypt filter method /None'];
        yield 'missing crypt filter' => [self::without($aes128(), 'CF'), 'Unsupported crypt filter method none'];
        yield 'AES-256 with an identity string filter' => [$aes256()->set('StrF', new PdfRawNode('/Identity')), 'different or identity'];
        yield 'AES-256 with identity filters' => [$aes256()->set('StmF', new PdfRawNode('/Identity'))->set('StrF', new PdfRawNode('/Identity')), 'different or identity'];
        yield 'AES-256 with the AESV2 crypt filter' => [$aes256()->set('CF', new PdfDictionaryNode([['StdCF', new PdfDictionaryNode([['CFM', new PdfRawNode('/AESV2')]])]])), 'AES-256 encryption (/R 6) requires the AESV3 crypt filter'];
        yield 'revision 4 with the AESV3 crypt filter' => [$aes128()->set('CF', new PdfDictionaryNode([['StdCF', new PdfDictionaryNode([['CFM', new PdfRawNode('/AESV3')]])]])), 'The AESV3 crypt filter requires AES-256 encryption'];
        yield 'AES-256 /Perms too short' => [$aes256()->set('Perms', new PdfStringNode('short')), 'does not match /Perms (wrong key)'];
        yield 'key length' => [$aes128()->set('CF', new PdfDictionaryNode([['StdCF', new PdfDictionaryNode([['CFM', new PdfRawNode('/V2')]])]]))->set('Length', new PdfRawNode('256')), 'Malformed encryption key length'];
    }

    #[DataProvider('unsupported')]
    public function test_rejects_unsupported_or_malformed_encryption(PdfDictionaryNode $encrypt, string $message): void
    {
        $this->expectException(ProtectionProcessException::class);
        $this->expectExceptionMessage($message);

        OpenedStandardSecurityHandler::open($encrypt, self::ID, '');
    }

    public function test_rejects_a_wrong_password(): void
    {
        $this->expectExceptionMessage('The password does not open this encrypted PDF.');

        OpenedStandardSecurityHandler::open((new Aes256StandardSecurityHandler('user', 'owner', -4, true))->encryptionDictionary(), self::ID, 'other');
    }

    public function test_checks_the_aes_256_file_key_against_perms(): void
    {
        $encrypt = (new Aes256StandardSecurityHandler('', 'owner', -4, true))->encryptionDictionary();

        foreach (['UE', 'Perms'] as $key) {
            $value = $encrypt->get($key);
            self::assertInstanceOf(PdfStringNode::class, $value);
            $bytes = $value->bytes;
            $bytes[3] = chr(ord($bytes[3]) ^ 0x01);

            try {
                OpenedStandardSecurityHandler::open((clone $encrypt)->set($key, new PdfStringNode($bytes)), self::ID, '');
                self::fail("a corrupted /$key was accepted");
            } catch (ProtectionProcessException $exception) {
                self::assertStringContainsString('does not match /Perms (wrong key)', $exception->getMessage(), $key);
            }
        }

        // /Perms is optional for readers, and /P is not required to agree with it.
        self::assertInstanceOf(OpenedStandardSecurityHandler::class, OpenedStandardSecurityHandler::open(self::without($encrypt, 'Perms'), self::ID, ''));
        self::assertInstanceOf(OpenedStandardSecurityHandler::class, OpenedStandardSecurityHandler::open((clone $encrypt)->set('P', new PdfRawNode('-3904')), self::ID, ''));
    }

    /**
     * Revision 3 with a 40-bit key, /O written with either reading of algorithm 3 step c: re-hashing the first
     * 5 bytes of each digest (qpdf) or the full 16-byte digest (the literal text, pdf.js).
     */
    public function test_opens_revision_3_short_keys_with_either_owner_key_derivation(): void
    {
        $encrypts = [
            'first n bytes' => self::rc4Revision3With40BitKey(fullDigest: false),
            'full digest' => self::rc4Revision3With40BitKey(fullDigest: true),
        ];
        self::assertNotEquals($encrypts['first n bytes']->get('O'), $encrypts['full digest']->get('O'));

        foreach ($encrypts as $variant => $encrypt) {
            $owner = $encrypt->get('O');
            self::assertInstanceOf(PdfStringNode::class, $owner);
            // Algorithm 1: RC4 with the first n + 5 bytes of MD5(file key, object number, generation).
            $objectKey = substr(md5(self::rc4Revision3FileKey($owner->bytes).substr(pack('V', 7), 0, 3)."\0\0", true), 0, 10);
            $cipher = StandardSecurityPrimitives::rc4($objectKey, 'payload');

            foreach (['user', 'owner'] as $password) {
                $opened = OpenedStandardSecurityHandler::open($encrypt, self::ID, $password);

                self::assertSame('payload', $opened->decrypt($cipher, 7, 0), "$variant / $password");
            }
        }

        $this->expectExceptionMessage('The password does not open this encrypted PDF.');
        OpenedStandardSecurityHandler::open($encrypts['full digest'], self::ID, 'other');
    }

    private static function rc4Revision3With40BitKey(bool $fullDigest): PdfDictionaryNode
    {
        $ownerDigest = md5(StandardSecurityPrimitives::padPassword('owner'), true);
        for ($i = 0; $i < 50; $i++) {
            $ownerDigest = md5($fullDigest ? $ownerDigest : substr($ownerDigest, 0, 5), true);
        }
        $owner = StandardSecurityPrimitives::rc4Rounds(substr($ownerDigest, 0, 5), StandardSecurityPrimitives::padPassword('user'));
        $user = StandardSecurityPrimitives::rc4Rounds(self::rc4Revision3FileKey($owner), md5(StandardSecurityPrimitives::PADDING.self::ID, true)).str_repeat("\0", 16);

        return new PdfDictionaryNode([
            ['Filter', new PdfRawNode('/Standard')],
            ['V', new PdfRawNode('2')],
            ['R', new PdfRawNode('3')],
            ['Length', new PdfRawNode('40')],
            ['O', new PdfStringNode($owner)],
            ['U', new PdfStringNode($user)],
            ['P', new PdfRawNode('-4')],
        ]);
    }

    /**
     * Algorithm 2: the 40-bit file key for the user password "user".
     */
    private static function rc4Revision3FileKey(string $owner): string
    {
        $digest = md5(StandardSecurityPrimitives::padPassword('user').$owner.pack('V', -4 & 0xFFFFFFFF).self::ID, true);
        for ($i = 0; $i < 50; $i++) {
            $digest = md5(substr($digest, 0, 5), true);
        }

        return substr($digest, 0, 5);
    }

    private static function without(PdfDictionaryNode $dictionary, string $key): PdfDictionaryNode
    {
        return new PdfDictionaryNode(array_values(array_filter($dictionary->entries(), static fn (array $entry): bool => $entry[0] !== $key)));
    }
}
