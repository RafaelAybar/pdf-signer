<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Integration;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Domain\Exception\ProtectionProcessException;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes128StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes256StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\EncryptedPdfDocument;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfDictionaryNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfObjectGraphReader;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfStringNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\StandardSecurityHandlerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\PdfDocumentPreparer;
use SignerPHP\PdfSigner\Presentation\Signer;
use SignerPHP\PdfSigner\Tests\Support\ProtectionPdfFixtures;

/**
 * Encrypted PDFs written by qpdf (see tests/Fixtures/encrypted/README.md): every supported standard
 * security handler, with the pages inside an encrypted object stream.
 */
final class EncryptedPdfFixturesTest extends TestCase
{
    /**
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function fixturesAndPasswords(): iterable
    {
        $fixtures = [
            'aes256-r6-object-streams.pdf' => 'user-pw',
            'aes128-r4-object-streams.pdf' => '',
            'aes128-r4-clear-metadata.pdf' => '',
            'rc4-128-r3.pdf' => 'user-pw',
            'rc4-128-v4-crypt-filter.pdf' => '',
            'rc4-40-r2.pdf' => '',
        ];
        foreach ($fixtures as $file => $userPassword) {
            yield "$file, user password" => [$file, $userPassword];
            yield "$file, owner password" => [$file, 'owner-pw'];
        }
    }

    #[DataProvider('fixturesAndPasswords')]
    public function test_the_clear_mirror_is_readable_by_pdf_core(string $file, string $password): void
    {
        $document = EncryptedPdfDocument::open(self::fixture($file), $password);
        self::assertNotNull($document);

        // The page tree lives in the encrypted object stream; pdf-core can only walk it once decrypted.
        $mirror = (new PdfDocumentPreparer)->prepare($document->plainMirror());
        self::assertNotNull($mirror->getPageInfo()->getPage(0));
        self::assertNull($mirror->getPageInfo()->getPage(1));
        self::assertSame(self::fixture($file), $document->content());
    }

    #[DataProvider('fixturesAndPasswords')]
    public function test_signs_the_encrypted_document_with_its_own_key(string $file, string $password): void
    {
        $signed = Signer::signer()
            ->withPdfContent(self::fixture($file))
            ->withPdfPassword($password)
            ->withCertificatePath(__DIR__.'/../../exemplos/cert.pfx', '1234**')
            ->withPadesBaselineB()
            ->withoutTimestamp()
            ->withoutDefaultAppearance()
            ->sign();

        self::assertStringStartsWith(self::fixture($file), $signed);
        self::assertDoesNotMatchRegularExpression('/\/M\s*\(D:/', $signed);

        $reopened = EncryptedPdfDocument::open($signed, $password);
        self::assertNotNull($reopened);
        $signingTimes = [];
        foreach ((new PdfObjectGraphReader)->read($reopened->plainMirror())->objects as $object) {
            if ($object->value instanceof PdfDictionaryNode && $object->value->rawToken('Type') === '/Sig') {
                $time = $object->value->get('M');
                $signingTimes[] = $time instanceof PdfStringNode ? $time->bytes : '';
            }
        }
        self::assertCount(1, $signingTimes);
        self::assertMatchesRegularExpression('/^D:\d{14}/', $signingTimes[0]);

        $validation = Signer::validation()->withPdfContent($signed)->validate();
        self::assertTrue($validation->allValid, (string) ($validation->entries[0]->reason ?? ''));
    }

    /**
     * The cross-reference and object streams are not in the mirror; pdf-core must still number new
     * objects after every number the encrypted file uses, or the signature revision would redefine them.
     */
    #[DataProvider('fixturesAndPasswords')]
    public function test_objects_added_to_the_mirror_get_numbers_that_are_free_in_the_encrypted_file(string $file, string $password): void
    {
        $content = self::fixture($file);
        $document = EncryptedPdfDocument::open($content, $password);
        self::assertNotNull($document);
        $size = self::trailerSize($content);

        self::assertSame($size - 1, (new PdfDocumentPreparer)->prepare($document->plainMirror())->getMaxOid());

        $signed = self::sign($content, $password);
        self::assertNewObjectsAreNumberedFrom($size, $document->plainMirror(), substr($signed, strlen($content)));
    }

    public function test_signs_a_document_whose_object_stream_has_the_highest_object_number(): void
    {
        $content = ProtectionPdfFixtures::aes256WithObjectStreamLast('', 'owner-pw');
        $document = EncryptedPdfDocument::open($content);
        self::assertNotNull($document);
        self::assertSame(6, (new PdfDocumentPreparer)->prepare($document->plainMirror())->getMaxOid());

        $signed = self::sign($content, '');

        self::assertNewObjectsAreNumberedFrom(7, $document->plainMirror(), substr($signed, strlen($content)));
        $validation = Signer::validation()->withPdfContent($signed)->validate();
        self::assertTrue($validation->allValid, (string) ($validation->entries[0]->reason ?? ''));
        self::assertQpdfChecks($signed, '');
    }

    /**
     * @return iterable<string, array{0: StandardSecurityHandlerInterface}>
     */
    public static function handlers(): iterable
    {
        yield 'AES-256' => [new Aes256StandardSecurityHandler('', 'owner-pw', -4, true)];
        yield 'AES-128' => [new Aes128StandardSecurityHandler('', 'owner-pw', -4, true, ProtectionPdfFixtures::DOCUMENT_ID)];
    }

    /**
     * ISO 32000-2 §7.4.10: a content stream whose own /Crypt filter is /Identity is stored in clear.
     */
    #[DataProvider('handlers')]
    public function test_signs_a_document_with_an_identity_crypt_filter_stream(StandardSecurityHandlerInterface $handler): void
    {
        $content = ProtectionPdfFixtures::encrypted($handler, [
            1 => '<< /Type /Catalog /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Contents 4 0 R >>',
            4 => ['<< /Length %LENGTH% /Filter /Crypt /DecodeParms << /Name /Identity >> >>', "q\nQ\n", false],
        ]);
        self::assertStringContainsString("stream\nq\nQ\n\nendstream", $content);
        $document = EncryptedPdfDocument::open($content);
        self::assertNotNull($document);
        $mirror = $document->plainMirror();
        self::assertStringNotContainsString('/Crypt', $mirror);
        self::assertSame("q\nQ\n", (new PdfObjectGraphReader)->read($mirror)->objects[4]->stream);

        $signed = self::sign($content, '');

        self::assertStringStartsWith($content, $signed);
        $validation = Signer::validation()->withPdfContent($signed)->validate();
        self::assertTrue($validation->allValid, (string) ($validation->entries[0]->reason ?? ''));
        self::assertQpdfChecks($signed, '');
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function fixtures(): iterable
    {
        foreach (glob(dirname(__DIR__).'/Fixtures/encrypted/*.pdf') ?: [] as $file) {
            yield basename($file) => [basename($file)];
        }
    }

    #[DataProvider('fixtures')]
    public function test_a_wrong_password_is_refused(string $file): void
    {
        $this->expectException(ProtectionProcessException::class);
        $this->expectExceptionMessage('The password does not open this encrypted PDF.');

        EncryptedPdfDocument::open(self::fixture($file), 'wrong-pw');
    }

    private static function sign(string $content, string $password): string
    {
        return Signer::signer()
            ->withPdfContent($content)
            ->withPdfPassword($password)
            ->withCertificatePath(__DIR__.'/../../exemplos/cert.pfx', '1234**')
            ->withPadesBaselineB()
            ->withoutTimestamp()
            ->withoutDefaultAppearance()
            ->sign();
    }

    private static function trailerSize(string $content): int
    {
        return (int) (new PdfObjectGraphReader)->encryption($content)['trailer']->rawToken('Size');
    }

    /**
     * Objects of the new revision either update a live object of the document or are numbered from /Size.
     */
    private static function assertNewObjectsAreNumberedFrom(int $size, string $mirror, string $revision): void
    {
        preg_match_all('/^(\d+) 0 obj\n(?!null\n)/m', $mirror, $live);
        preg_match_all('/^(\d+) \d+ obj\b/m', $revision, $written);
        self::assertNotEmpty($written[1]);

        $added = array_diff(array_map('intval', $written[1]), array_map('intval', $live[1]));
        self::assertNotEmpty($added);
        foreach ($added as $number) {
            self::assertGreaterThanOrEqual($size, $number, 'object '.$number.' reuses a number of the encrypted file');
        }
    }

    private static function assertQpdfChecks(string $pdf, string $password): void
    {
        if (trim((string) shell_exec('command -v qpdf 2>/dev/null')) === '') {
            if (getenv('CI') !== false && getenv('CI') !== '') {
                self::fail('qpdf is required in CI to check signed encrypted PDFs.');
            }

            return;
        }

        // .pdf: Ubuntu's AppArmor profile for qpdf refuses files without a PDF or JSON extension.
        $placeholder = (string) tempnam(sys_get_temp_dir(), 'enc-fixture');
        $file = $placeholder.'.pdf';
        rename($placeholder, $file);
        file_put_contents($file, $pdf);
        try {
            exec('qpdf --password='.escapeshellarg($password).' --check '.escapeshellarg($file).' 2>&1', $output, $code);
            self::assertSame(0, $code, implode("\n", $output));
        } finally {
            @unlink($file);
        }
    }

    private static function fixture(string $file): string
    {
        return (string) file_get_contents(dirname(__DIR__).'/Fixtures/encrypted/'.$file);
    }
}
