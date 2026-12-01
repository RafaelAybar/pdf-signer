<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption;

/**
 * Cross-reference table sections (ISO 32000-2 §7.5.4) listing only the objects that are present,
 * one subsection per run of consecutive object numbers. Absent numbers need no entry, so the
 * output size does not depend on how sparse the object numbers are.
 */
final class PdfCrossReferenceTable
{
    /**
     * A complete table: the head of the free list (object 0) followed by the in-use objects.
     *
     * @param  array<int, array{0:int,1:int}>  $offsets  object number => [byte offset, generation]
     */
    public static function complete(array $offsets): string
    {
        return "xref\n0 1\n0000000000 65535 f\r\n".self::subsections($offsets);
    }

    /**
     * The table of an incremental update: only the objects it adds or changes.
     *
     * @param  array<int, array{0:int,1:int}>  $offsets  object number => [byte offset, generation]
     */
    public static function update(array $offsets): string
    {
        return "xref\n".self::subsections($offsets);
    }

    /**
     * @param  array<int, array{0:int,1:int}>  $offsets
     */
    private static function subsections(array $offsets): string
    {
        ksort($offsets);
        $sections = '';
        $run = [];
        $previous = null;
        foreach ($offsets as $number => $entry) {
            if ($previous !== null && $number !== $previous + 1) {
                $sections .= self::subsection($run);
                $run = [];
            }
            $run[$number] = $entry;
            $previous = $number;
        }

        return $run === [] ? $sections : $sections.self::subsection($run);
    }

    /**
     * @param  array<int, array{0:int,1:int}>  $run  consecutive object numbers
     */
    private static function subsection(array $run): string
    {
        $lines = (int) array_key_first($run).' '.count($run)."\n";
        foreach ($run as [$offset, $generation]) {
            $lines .= sprintf('%010d %05d n', $offset, $generation)."\r\n";
        }

        return $lines;
    }
}
