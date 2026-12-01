<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption\StandardSecurityPrimitives;

final class StandardSecurityPrimitivesTest extends TestCase
{
    public function test_revision_2_to_4_passwords_are_converted_to_pdf_doc_encoding(): void
    {
        // ISO 32000-2 Annex D: € is 0xA0, — is 0x84, ˘ is 0x18, ž is 0x9E; Latin-1 characters keep their code.
        self::assertStringStartsWith("p\xA0ss", StandardSecurityPrimitives::padPassword('p€ss'));
        self::assertStringStartsWith("\x84\x18\x9E\xE7", StandardSecurityPrimitives::padPassword('—˘žç'));
        self::assertSame(substr('plain'.StandardSecurityPrimitives::PADDING, 0, 32), StandardSecurityPrimitives::padPassword('plain'));

        // Characters PDFDocEncoding cannot represent (2, 3 and 4 UTF-8 bytes) leave the password as raw bytes.
        foreach (['Ωmega€', 'ok✓€', "p\u{1F512}€"] as $password) {
            self::assertSame(substr($password.StandardSecurityPrimitives::PADDING, 0, 32), StandardSecurityPrimitives::padPassword($password));
        }
    }

    public function test_revision_6_passwords_are_prepared_with_saslprep_mappings(): void
    {
        self::assertSame('IX', StandardSecurityPrimitives::prepareUtf8Password("I\u{00AD}X"));
        self::assertSame('a b c', StandardSecurityPrimitives::prepareUtf8Password("a\u{00A0}b\u{3000}c"));
        self::assertSame("\xFFraw", StandardSecurityPrimitives::prepareUtf8Password("\xFFraw"));
        self::assertSame(str_repeat('p', 127), StandardSecurityPrimitives::prepareUtf8Password(str_repeat('p', 130)));

        if (class_exists(\Normalizer::class)) {
            // NFKC: ROMAN NUMERAL NINE is compatibility-equivalent to "IX".
            self::assertSame('IX', StandardSecurityPrimitives::prepareUtf8Password("\u{2168}"));
        }
    }
}
