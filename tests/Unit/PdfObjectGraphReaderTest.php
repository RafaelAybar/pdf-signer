<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Application\DTO\ProtectionOptionsDto;
use SignerPHP\PdfSigner\Domain\Exception\ProtectionProcessException;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes128StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes256StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\EncryptedPdfDocument;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfArrayNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfDictionaryNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfIndirectObject;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfObjectGraphReader;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfRawNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\StandardSecurityHandlerInterface;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\NativePdfProtectionApplier;
use SignerPHP\PdfSigner\Tests\Support\ProtectionPdfFixtures;
use SignerPHP\PdfSigner\Tests\Support\StandardSecurityTestDecryptor;

final class PdfObjectGraphReaderTest extends TestCase
{
    private const PAGES = [
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Contents 4 0 R >>',
    ];

    /**
     * @return iterable<string, array{0: array<int, string>}>
     */
    public static function cyclicLengths(): iterable
    {
        yield 'a stream whose /Length is itself' => [[4 => "<< /Length 4 0 R >>\nstream\nq\nQ\n\nendstream"]];
        yield 'two streams whose /Length refer to each other' => [[
            4 => "<< /Length 5 0 R >>\nstream\nq\nQ\n\nendstream",
            5 => "<< /Length 4 0 R >>\nstream\nq\nQ\n\nendstream",
        ]];
    }

    /**
     * @param  array<int, string>  $streams
     */
    #[DataProvider('cyclicLengths')]
    public function test_reads_streams_whose_indirect_length_is_cyclic(array $streams): void
    {
        $graph = (new PdfObjectGraphReader)->read(ProtectionPdfFixtures::build(self::PAGES + $streams, '/Root 1 0 R'));

        foreach (array_keys($streams) as $number) {
            self::assertSame("q\nQ\n", $graph->objects[$number]->stream);
        }
    }

    /**
     * @param  array<int, string>  $streams
     */
    #[DataProvider('cyclicLengths')]
    public function test_reads_encrypted_streams_whose_indirect_length_is_cyclic(array $streams): void
    {
        $handler = new Aes256StandardSecurityHandler('', 'owner', -4, true);
        $objects = self::PAGES;
        foreach ($streams as $number => $body) {
            // With a cyclic /Length the data ends at the EOL before "endstream" (§7.3.8.1), so cipher text
            // that happens to end in CR or LF is ambiguous there; pick an IV that avoids it.
            do {
                $cipherText = $handler->encrypt("q\nQ\n", $number, 0);
            } while (in_array(substr($cipherText, -1), ["\r", "\n"], true));
            $objects[$number] = [substr($body, 0, (int) strpos($body, "\nstream")), $cipherText, false];
        }
        $document = EncryptedPdfDocument::open(ProtectionPdfFixtures::encrypted($handler, $objects));
        self::assertNotNull($document);

        $graph = (new PdfObjectGraphReader)->read($document->plainMirror());
        foreach (array_keys($streams) as $number) {
            self::assertSame("q\nQ\n", $graph->objects[$number]->stream);
        }
    }

    /**
     * @return iterable<string, array{0: StandardSecurityHandlerInterface}>
     */
    public static function handlers(): iterable
    {
        yield 'AES-256' => [new Aes256StandardSecurityHandler('', 'owner', -4, true)];
        yield 'AES-128' => [new Aes128StandardSecurityHandler('', 'owner', -4, true, ProtectionPdfFixtures::DOCUMENT_ID)];
    }

    /**
     * @return iterable<string, array{0: StandardSecurityHandlerInterface, 1: string}>
     */
    public static function identityCryptFilters(): iterable
    {
        foreach (self::handlers() as $name => [$handler]) {
            yield "{$name}, /Name /Identity" => [$handler, '/DecodeParms << /Name /Identity >>'];
            yield "{$name}, /Name null" => [$handler, '/DecodeParms << /Name null >>'];
        }
    }

    #[DataProvider('identityCryptFilters')]
    public function test_an_identity_crypt_filter_leaves_the_stream_in_clear(StandardSecurityHandlerInterface $handler, string $parameters): void
    {
        $content = self::mirror($handler, ['<< /Length %LENGTH% /Filter /Crypt '.$parameters.' >>', "q\nQ\n", false]);

        self::assertStringNotContainsString('/Crypt', $content);
        $stream = (new PdfObjectGraphReader)->read($content)->objects[4];
        self::assertSame("q\nQ\n", $stream->stream);
        self::assertFalse(self::dictionary($stream)->has('Filter'));
        self::assertFalse(self::dictionary($stream)->has('DecodeParms'));
    }

    #[DataProvider('handlers')]
    public function test_a_crypt_filter_without_parameters_is_the_identity(StandardSecurityHandlerInterface $handler): void
    {
        $data = (string) gzcompress("q\nQ\n");
        $content = self::mirror($handler, ['<< /Length %LENGTH% /Filter [/Crypt /FlateDecode] /DecodeParms [null null] >>', $data, false]);

        $stream = (new PdfObjectGraphReader)->read($content)->objects[4];
        self::assertSame($data, $stream->stream);
        self::assertEquals(new PdfArrayNode([new PdfRawNode('/FlateDecode')]), self::dictionary($stream)->get('Filter'));
        self::assertEquals(new PdfArrayNode([new PdfRawNode('null')]), self::dictionary($stream)->get('DecodeParms'));
    }

    /**
     * @return iterable<string, array{0: StandardSecurityHandlerInterface, 1: string, 2: array<int, string>}>
     */
    public static function indirectParameterArrays(): iterable
    {
        foreach (self::handlers() as $name => [$handler]) {
            yield "{$name}, indirect array" => [$handler, '9 0 R', [9 => '[<< /Name /Identity >> << /Predictor 1 >>]']];
            yield "{$name}, indirect element" => [$handler, '[9 0 R << /Predictor 1 >>]', [9 => '<< /Name /Identity >>']];
            yield "{$name}, indirect array with an indirect element" => [$handler, '9 0 R', [9 => '[10 0 R << /Predictor 1 >>]', 10 => '<< /Name /Identity >>']];
        }
    }

    /**
     * @param  array<int, string>  $objects
     */
    #[DataProvider('indirectParameterArrays')]
    public function test_indirect_parameter_arrays_select_the_crypt_parameters(StandardSecurityHandlerInterface $handler, string $parameters, array $objects): void
    {
        $data = (string) gzcompress("q\nQ\n");
        $document = EncryptedPdfDocument::open(ProtectionPdfFixtures::encrypted($handler, self::PAGES + [
            4 => ['<< /Length %LENGTH% /Filter [/Crypt /FlateDecode] /DecodeParms '.$parameters.' >>', $data, false],
        ] + $objects));
        self::assertNotNull($document);

        $stream = (new PdfObjectGraphReader)->read($document->plainMirror())->objects[4];
        self::assertSame($data, $stream->stream);
        self::assertEquals(new PdfArrayNode([new PdfRawNode('/FlateDecode')]), self::dictionary($stream)->get('Filter'));
        // The parameters of the remaining filter are kept.
        $remaining = self::dictionary($stream)->get('DecodeParms');
        self::assertInstanceOf(PdfArrayNode::class, $remaining);
        self::assertInstanceOf(PdfDictionaryNode::class, $remaining->items[0]);
        self::assertSame('1', $remaining->items[0]->rawToken('Predictor'));
    }

    #[DataProvider('handlers')]
    public function test_a_crypt_filter_naming_the_default_stream_filter_decrypts_the_stream(StandardSecurityHandlerInterface $handler): void
    {
        $content = self::mirror($handler, ['<< /Length %LENGTH% /Filter [/Crypt] /DecodeParms [<< /Type /CryptFilterDecodeParms /Name /StdCF >>] >>', "q\nQ\n"]);

        $stream = (new PdfObjectGraphReader)->read($content)->objects[4];
        self::assertSame("q\nQ\n", $stream->stream);
        self::assertSame(['Length'], array_column(self::dictionary($stream)->entries(), 0));
    }

    #[DataProvider('handlers')]
    public function test_rejects_an_unknown_crypt_filter(StandardSecurityHandlerInterface $handler): void
    {
        $this->expectException(ProtectionProcessException::class);
        $this->expectExceptionMessage('Unsupported per-stream crypt filter /Other in stream object 4.');

        self::mirror($handler, ['<< /Length %LENGTH% /Filter /Crypt /DecodeParms << /Name /Other >> >>', "q\nQ\n"]);
    }

    public function test_protecting_a_clear_document_drops_its_identity_crypt_filter(): void
    {
        $source = ProtectionPdfFixtures::build(self::PAGES + [
            4 => "<< /Length 4 /Filter /Crypt >>\nstream\nq\nQ\n\nendstream",
        ], '/Root 1 0 R /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>]');

        $protected = (new NativePdfProtectionApplier)->apply($source, new ProtectionOptionsDto('owner', 'user'));

        self::assertStringNotContainsString('/Crypt ', $protected);
        $stream = (new StandardSecurityTestDecryptor($protected))->decryptedObjects('user')[4];
        self::assertSame("q\nQ\n", $stream['stream']);
        self::assertInstanceOf(PdfDictionaryNode::class, $stream['value']);
        self::assertFalse($stream['value']->has('Filter'));
    }

    /**
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function invalidCryptFilters(): iterable
    {
        yield 'a crypt filter other than /Identity in a clear document' => [
            '/Filter /Crypt /DecodeParms << /Name /StdCF >>', 'Unsupported per-stream crypt filter /StdCF in stream object 4.',
        ];
        yield 'a crypt filter after a decoding filter' => [
            '/Filter [/FlateDecode /Crypt]', 'Stream object 4 applies the /Crypt filter after another filter.',
        ];
        yield 'a crypt filter name that is not a name' => [
            '/Filter /Crypt /DecodeParms << /Name 1 >>', 'Invalid crypt filter /Name in stream object 4.',
        ];
    }

    #[DataProvider('handlers')]
    public function test_indirect_crypt_filter_parameters_are_resolved(StandardSecurityHandlerInterface $handler): void
    {
        // Object 9 comes after the stream in the cross-reference table.
        $document = EncryptedPdfDocument::open(ProtectionPdfFixtures::encrypted($handler, self::PAGES + [
            4 => ['<< /Length %LENGTH% /Filter /Crypt /DecodeParms 9 0 R >>', "q\nQ\n", false],
            9 => '<< /Type /CryptFilterDecodeParms /Name /Identity >>',
        ]));
        self::assertNotNull($document);

        $stream = (new PdfObjectGraphReader)->read($document->plainMirror())->objects[4];
        self::assertSame("q\nQ\n", $stream->stream);
        self::assertFalse(self::dictionary($stream)->has('Filter'));
    }

    /**
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function indirectCryptFilterParameters(): iterable
    {
        yield 'a dictionary naming /Identity' => ['<< /Name /Identity >>', ''];
        yield 'null' => ['null', ''];
        yield 'a dictionary naming another filter' => ['<< /Name /StdCF >>', 'Unsupported per-stream crypt filter /StdCF in stream object 4.'];
        yield 'not a dictionary' => ['42', 'Unsupported /DecodeParms of the /Crypt filter of stream object 4.'];
    }

    #[DataProvider('indirectCryptFilterParameters')]
    public function test_indirect_crypt_filter_parameters_in_a_clear_document(string $parameters, string $error): void
    {
        $source = ProtectionPdfFixtures::build(self::PAGES + [
            4 => "<< /Length 4 /Filter /Crypt /DecodeParms 9 0 R >>\nstream\nq\nQ\n\nendstream",
            9 => $parameters,
        ], '/Root 1 0 R');
        if ($error !== '') {
            $this->expectException(ProtectionProcessException::class);
            $this->expectExceptionMessage($error);
        }

        $stream = (new PdfObjectGraphReader)->read($source)->objects[4];

        self::assertFalse(self::dictionary($stream)->has('Filter'));
        self::assertFalse(self::dictionary($stream)->has('DecodeParms'));
    }

    #[DataProvider('invalidCryptFilters')]
    public function test_rejects_invalid_crypt_filters(string $entries, string $message): void
    {
        $source = ProtectionPdfFixtures::build(self::PAGES + [4 => "<< /Length 4 {$entries} >>\nstream\nq\nQ\n\nendstream"], '/Root 1 0 R');

        $this->expectException(ProtectionProcessException::class);
        $this->expectExceptionMessage($message);

        (new PdfObjectGraphReader)->read($source);
    }

    /**
     * @param  array{0: string, 1: string, 2?: bool}  $contentStream
     */
    private static function mirror(StandardSecurityHandlerInterface $handler, array $contentStream): string
    {
        $document = EncryptedPdfDocument::open(ProtectionPdfFixtures::encrypted($handler, self::PAGES + [4 => $contentStream]));
        self::assertNotNull($document);

        return $document->plainMirror();
    }

    private static function dictionary(PdfIndirectObject $object): PdfDictionaryNode
    {
        self::assertInstanceOf(PdfDictionaryNode::class, $object->value);

        return $object->value;
    }
}
