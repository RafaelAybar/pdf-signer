<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes256StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\EncryptedPdfDocument;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfObjectGraphReader;
use SignerPHP\PdfSigner\Tests\Support\ProtectionPdfFixtures;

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
            $objects[$number] = [substr($body, 0, (int) strpos($body, "\nstream")), "q\nQ\n"];
        }
        $document = EncryptedPdfDocument::open(ProtectionPdfFixtures::encrypted($handler, $objects));
        self::assertNotNull($document);

        $graph = (new PdfObjectGraphReader)->read($document->plainMirror());
        foreach (array_keys($streams) as $number) {
            self::assertSame("q\nQ\n", $graph->objects[$number]->stream);
        }
    }
}
