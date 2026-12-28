<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SignerPHP\PdfSigner\Infrastructure\Legacy\Pkcs12ImportBudget;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Asn1Node;
use SignerPHP\PdfSigner\Infrastructure\Native\Service\Cms\Der;

final class Pkcs12ImportBudgetTest extends TestCase
{
    private static function integer(string $bytes): Asn1Node
    {
        return Asn1Node::readExact(Der::tlv(Asn1Node::TAG_INTEGER, $bytes));
    }

    public function test_mac_and_encryption_share_one_budget(): void
    {
        $budget = new Pkcs12ImportBudget;
        self::assertSame(1, $budget->reserve(null));
        self::assertSame(300000, $budget->reserve(self::integer("\x04\x93\xe0"), 3));
        self::assertSame(99999, $budget->reserve(self::integer("\x01\x86\x9f")));

        $this->expectException(\UnexpectedValueException::class);
        $budget->reserve(null);
    }

    #[DataProvider('invalidIterations')]
    public function test_rejects_invalid_iteration_counts(string $bytes): void
    {
        $this->expectException(\UnexpectedValueException::class);
        (new Pkcs12ImportBudget)->reserve(self::integer($bytes));
    }

    /** @return array<string, array{string}> */
    public static function invalidIterations(): array
    {
        return [
            'empty' => [''],
            'zero' => ["\x00"],
            'negative' => ["\xff"],
            'over budget' => ["\x0f\x42\x41"],
            'too large to parse' => ["\x01\x00\x00\x00"],
        ];
    }

    public function test_counts_derived_key_and_iv_blocks(): void
    {
        $budget = new Pkcs12ImportBudget;
        self::assertSame(333333, $budget->reserve(self::integer("\x05\x16\x15"), 3));

        $this->expectException(\UnexpectedValueException::class);
        $budget->reserve(null, 2);
    }
}
