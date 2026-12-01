<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Support;

use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\Aes256StandardSecurityHandler;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfDictionaryNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfIndirectObject;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfObjectGraph;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfObjectSerializer;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfRawNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\PdfStringNode;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\StandardSecurityHandlerInterface;

/**
 * Hand-built PDFs exercising the syntax the native encryption has to preserve.
 */
final class ProtectionPdfFixtures
{
    public const PAGE_TEXT = 'Protected (native) text';

    public const METADATA = '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"/><?xpacket end="w"?>';

    /**
     * @param  array<int, string>  $objects  object number => object body (between "obj" and "endobj")
     */
    public static function build(array $objects, string $trailer, string $version = '1.4'): string
    {
        $pdf = "%PDF-{$version}\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [];

        foreach ($objects as $number => $body) {
            $offsets[$number] = strlen($pdf);
            $pdf .= $number." 0 obj\n".$body."\nendobj\n";
        }

        $size = max(array_keys($objects)) + 1;
        $xrefOffset = strlen($pdf);
        $pdf .= "xref\n0 {$size}\n0000000000 65535 f \n";
        for ($number = 1; $number < $size; $number++) {
            $pdf .= isset($offsets[$number])
                ? sprintf("%010d 00000 n \n", $offsets[$number])
                : "0000000000 00000 f \n";
        }

        return $pdf."trailer\n<< /Size {$size} {$trailer} >>\nstartxref\n{$xrefOffset}\n%%EOF\n";
    }

    public const DOCUMENT_ID = "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF";

    /**
     * An encrypted document with a classic cross-reference table: the encryption dictionary is added as the
     * object after the last one and /ID is {@see DOCUMENT_ID}. Object bodies must not contain strings.
     *
     * @param  array<int, string|array{0: string, 1: string, 2?: bool}>  $objects  object number => body, or
     *                                                                             [dictionary, clear stream data, encrypt the data (default true)],
     *                                                                             "%LENGTH%" in the dictionary being replaced by the data length
     */
    public static function encrypted(StandardSecurityHandlerInterface $handler, array $objects, string $version = '1.7'): string
    {
        $bodies = [];
        foreach ($objects as $number => $object) {
            if (is_string($object)) {
                $bodies[$number] = $object;

                continue;
            }
            $data = ($object[2] ?? true) ? $handler->encrypt($object[1], $number, 0) : $object[1];
            $bodies[$number] = str_replace('%LENGTH%', (string) strlen($data), $object[0])."\nstream\n".$data."\nendstream";
        }
        $encryptNumber = max(array_keys($bodies)) + 1;
        $bodies[$encryptNumber] = PdfObjectSerializer::serialize($handler->encryptionDictionary(), null);
        $id = bin2hex(self::DOCUMENT_ID);

        return self::build($bodies, "/Root 1 0 R /Encrypt {$encryptNumber} 0 R /ID [<{$id}> <{$id}>]", $version);
    }

    /**
     * A document with literal/hex strings (escapes, nested parentheses, UTF-16BE), a compressed content
     * stream, an indirect /Length, non-dictionary objects, an annotation, metadata and an /ID.
     */
    public static function richPdf(): string
    {
        $content = gzcompress("BT /F1 18 Tf 36 100 Td (Protected \\(native\\) text) Tj ET\n");
        $plain = "q 0 0 1 rg 10 10 50 50 re f Q\n";

        return self::build([
            1 => '<< /Type /Catalog /Pages 2 0 R /Metadata 9 0 R /Lang (pt-BR) >>',
            2 => '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents [4 0 R 6 0 R] '
                .'/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Annots [8 0 R] >>',
            4 => '<< /Length '.strlen($content)." /Filter /FlateDecode >>\nstream\n".$content."\nendstream",
            5 => '<< /Title (Caf\\351 \\(com\\) \\\\barra\\\\ e linha\\nnova) /Author <FEFF00C1006E0061> /Producer (SignerPHP % not a comment) /Keywords (a(b)c) >>',
            6 => "<< /Length 7 0 R >>\nstream\n".$plain.'endstream',
            7 => (string) strlen($plain),
            8 => '<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /Contents (Nota \\(anota\\347\\343o\\)) /NM <6E6F7461> >>',
            9 => '<< /Type /Metadata /Subtype /XML /Length '.strlen(self::METADATA)." >>\nstream\n".self::METADATA."\nendstream",
            10 => '[(item) 1 2.5 -3 true null /Name <00ff>]',
            11 => '(standalone string)',
        ], '/Root 1 0 R /Info 5 0 R /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>]');
    }

    /**
     * An AES-256 document whose pages sit in an encrypted object stream that has the highest object number
     * (6), above the encryption dictionary (4) and the cross-reference stream (5): /Size 7.
     */
    public static function aes256WithObjectStreamLast(string $userPassword, string $ownerPassword): string
    {
        $handler = new Aes256StandardSecurityHandler($userPassword, $ownerPassword, -4, true);
        $index = '';
        $body = '';
        foreach ([
            1 => '<< /Type /Catalog /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>',
        ] as $number => $object) {
            $index .= $number.' '.strlen($body).' ';
            $body .= $object."\n";
        }
        $objectStream = $handler->encrypt((string) gzcompress($index.$body), 6, 0);

        $pdf = "%PDF-1.7\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [4 => strlen($pdf)];
        $pdf .= "4 0 obj\n".PdfObjectSerializer::serialize($handler->encryptionDictionary(), null)."\nendobj\n";
        $offsets[6] = strlen($pdf);
        $pdf .= "6 0 obj\n<< /Type /ObjStm /N 3 /First ".strlen($index).' /Filter /FlateDecode /Length '.strlen($objectStream)." >>\nstream\n"
            .$objectStream."\nendstream\nendobj\n";
        $offsets[5] = strlen($pdf);

        $rows = pack('CNn', 0, 0, 65535);
        foreach ([1 => 0, 2 => 1, 3 => 2] as $streamIndex) {
            $rows .= pack('CNn', 2, 6, $streamIndex);
        }
        foreach ([4, 5, 6] as $number) {
            $rows .= pack('CNn', 1, $offsets[$number], 0);
        }
        $pdf .= "5 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Encrypt 4 0 R "
            .'/ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>] /Length '.strlen($rows)." >>\nstream\n"
            .$rows."\nendstream\nendobj\n";

        return $pdf."startxref\n".$offsets[5]."\n%%EOF\n";
    }

    /**
     * A catalog (1), a page (2) and the page tree numbered 1000000, with every number in between absent.
     */
    public static function sparseGraph(): PdfObjectGraph
    {
        $objects = [
            1 => new PdfIndirectObject(1, 0, new PdfDictionaryNode([
                ['Type', new PdfRawNode('/Catalog')],
                ['Pages', new PdfRawNode('1000000 0 R')],
            ])),
            2 => new PdfIndirectObject(2, 0, new PdfDictionaryNode([
                ['Type', new PdfRawNode('/Page')],
                ['Parent', new PdfRawNode('1000000 0 R')],
                ['MediaBox', new PdfRawNode('[0 0 100 100]')],
                ['Resources', new PdfDictionaryNode],
            ])),
            1000000 => new PdfIndirectObject(1000000, 0, new PdfDictionaryNode([
                ['Type', new PdfRawNode('/Pages')],
                ['Kids', new PdfRawNode('[2 0 R]')],
                ['Count', new PdfRawNode('1')],
                ['Note', new PdfStringNode('far away')],
            ])),
        ];

        return new PdfObjectGraph('1.7', new PdfDictionaryNode([['Root', new PdfRawNode('1 0 R')]]), $objects);
    }
}
