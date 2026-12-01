<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Infrastructure\Native\Service\Encryption;

use SignerPHP\PdfSigner\Domain\Exception\ProtectionProcessException;

/**
 * Building blocks of the standard security handler (ISO 32000-2 §7.6.4), shared by the handlers
 * that create encryption and the one that opens an encrypted document.
 */
final class StandardSecurityPrimitives
{
    public const PADDING = "\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08"
        ."\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A";

    /**
     * PDFDocEncoding bytes of the characters it places outside their Latin-1 positions (ISO 32000-2 Annex D, table D.2).
     */
    private const PDF_DOC_ENCODING = [
        0x02D8 => 0x18, 0x02C7 => 0x19, 0x02C6 => 0x1A, 0x02D9 => 0x1B, 0x02DD => 0x1C, 0x02DB => 0x1D, 0x02DA => 0x1E, 0x02DC => 0x1F,
        0x2022 => 0x80, 0x2020 => 0x81, 0x2021 => 0x82, 0x2026 => 0x83, 0x2014 => 0x84, 0x2013 => 0x85, 0x0192 => 0x86, 0x2044 => 0x87,
        0x2039 => 0x88, 0x203A => 0x89, 0x2212 => 0x8A, 0x2030 => 0x8B, 0x201E => 0x8C, 0x201C => 0x8D, 0x201D => 0x8E, 0x2018 => 0x8F,
        0x2019 => 0x90, 0x201A => 0x91, 0x2122 => 0x92, 0xFB01 => 0x93, 0xFB02 => 0x94, 0x0141 => 0x95, 0x0152 => 0x96, 0x0160 => 0x97,
        0x0178 => 0x98, 0x017D => 0x99, 0x0131 => 0x9A, 0x0142 => 0x9B, 0x0153 => 0x9C, 0x0161 => 0x9D, 0x017E => 0x9E, 0x20AC => 0xA0,
    ];

    /**
     * Revisions 2–4: the password in PDFDocEncoding, padded or truncated to 32 bytes. UTF-8 input is converted
     * when every character has a PDFDocEncoding byte (Latin-1 characters keep their code; the others follow
     * table D.2); anything else, including invalid UTF-8, is used as raw bytes.
     */
    public static function padPassword(#[\SensitiveParameter] string $password): string
    {
        return substr(self::toPdfDocEncoding($password).self::PADDING, 0, 32);
    }

    /**
     * Revision 6 (§7.6.4.3.3): the UTF-8 password, prepared with a subset of SASLprep (RFC 4013) and truncated
     * to 127 bytes. The characters "commonly mapped to nothing" (RFC 3454 table B.1) are removed, non-ASCII
     * spaces (table C.1.2) become U+0020 and, when ext-intl is available, the result is normalized to NFKC.
     * Prohibited-output and bidirectional checks are not performed; invalid UTF-8 is used as is.
     */
    public static function prepareUtf8Password(#[\SensitiveParameter] string $password): string
    {
        $mapped = preg_replace(
            [
                '/[\x{00AD}\x{034F}\x{1806}\x{180B}-\x{180D}\x{200B}-\x{200D}\x{2060}\x{FE00}-\x{FE0F}\x{FEFF}]/u',
                '/[\x{00A0}\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}]/u',
            ],
            ['', ' '],
            $password,
        );
        if ($mapped !== null) {
            $password = $mapped;
            if (class_exists(\Normalizer::class)) {
                $normalized = \Normalizer::normalize($password, \Normalizer::FORM_KC);
                $password = is_string($normalized) ? $normalized : $password;
            }
        }

        return substr($password, 0, 127);
    }

    /**
     * Revision 3+: MD5 applied 50 more times to the first $length bytes (or, with $fullDigest, to the whole
     * 16-byte digest); returns a $length-byte key. Both are the same for 16-byte keys.
     */
    public static function iterateMd5(string $digest, int $length, bool $fullDigest = false): string
    {
        for ($i = 0; $i < 50; $i++) {
            $digest = md5($fullDigest ? $digest : substr($digest, 0, $length), true);
        }

        return substr($digest, 0, $length);
    }

    /**
     * RC4 with the key, then 19 more passes with the key XOR-ed with the pass number (revision 3+).
     * Applying the passes in reverse order (19 down to 0) undoes them.
     */
    public static function rc4Rounds(string $key, string $data, bool $reverse = false): string
    {
        $rounds = $reverse ? range(19, 0) : range(0, 19);
        foreach ($rounds as $round) {
            $roundKey = '';
            for ($i = 0, $length = strlen($key); $i < $length; $i++) {
                $roundKey .= chr(ord($key[$i]) ^ $round);
            }

            $data = self::rc4($roundKey, $data);
        }

        return $data;
    }

    /**
     * RC4 is implemented in PHP because OpenSSL 3 only provides it through the legacy provider.
     */
    public static function rc4(string $key, string $data): string
    {
        $state = range(0, 255);
        $keyLength = strlen($key);

        for ($i = 0, $j = 0; $i < 256; $i++) {
            $j = ($j + $state[$i] + ord($key[$i % $keyLength])) & 0xFF;
            [$state[$i], $state[$j]] = [$state[$j], $state[$i]];
        }

        $output = '';
        for ($n = 0, $i = 0, $j = 0, $length = strlen($data); $n < $length; $n++) {
            $i = ($i + 1) & 0xFF;
            $j = ($j + $state[$i]) & 0xFF;
            [$state[$i], $state[$j]] = [$state[$j], $state[$i]];
            $output .= chr(ord($data[$n]) ^ $state[($state[$i] + $state[$j]) & 0xFF]);
        }

        return $output;
    }

    /**
     * Algorithm 2.B: hardened hash for revision 6.
     */
    public static function hashR6(#[\SensitiveParameter] string $password, string $salt, string $userEntry): string
    {
        $key = hash('sha256', $password.$salt.$userEntry, true);
        $round = 0;

        while (true) {
            $block = str_repeat($password.$key.$userEntry, 64);
            $encrypted = self::openssl($block, 'aes-128-cbc', substr($key, 0, 16), OPENSSL_ZERO_PADDING, substr($key, 16, 16));

            // The first 16 bytes taken as a big-endian number, modulo 3, equals the sum of those bytes modulo 3 (256 ≡ 1 mod 3).
            $algorithm = match (array_sum(array_map('ord', str_split(substr($encrypted, 0, 16)))) % 3) {
                0 => 'sha256',
                1 => 'sha384',
                default => 'sha512',
            };
            $key = hash($algorithm, $encrypted, true);
            $round++;

            if ($round >= 64 && ord($encrypted[strlen($encrypted) - 1]) <= $round - 32) {
                return substr($key, 0, 32);
            }
        }
    }

    public static function openssl(string $data, string $cipher, string $key, int $options, string $iv): string
    {
        $result = openssl_encrypt($data, $cipher, $key, OPENSSL_RAW_DATA | $options, $iv);
        if ($result === false) {
            throw new ProtectionProcessException(sprintf('OpenSSL could not encrypt data with %s.', $cipher));
        }

        return $result;
    }

    public static function opensslDecrypt(string $data, string $cipher, string $key, int $options, string $iv): ?string
    {
        $result = openssl_decrypt($data, $cipher, $key, OPENSSL_RAW_DATA | $options, $iv);

        return $result === false ? null : $result;
    }

    private static function toPdfDocEncoding(#[\SensitiveParameter] string $password): string
    {
        if (preg_match('/^[\x00-\x7F]*$/', $password) === 1 || preg_match_all('/./su', $password, $chars) === false) {
            return $password;
        }

        $encoded = '';
        foreach ($chars[0] as $char) {
            $codePoint = self::codePoint($char);
            $byte = self::PDF_DOC_ENCODING[$codePoint] ?? ($codePoint <= 0xFF ? $codePoint : null);
            if ($byte === null) {
                return $password;
            }

            $encoded .= chr($byte);
        }

        return $encoded;
    }

    /**
     * Code point of one valid UTF-8 character (1 to 4 bytes).
     */
    private static function codePoint(string $char): int
    {
        $bytes = array_map('ord', str_split($char));

        return match (count($bytes)) {
            1 => $bytes[0],
            2 => (($bytes[0] & 0x1F) << 6) | ($bytes[1] & 0x3F),
            3 => (($bytes[0] & 0x0F) << 12) | (($bytes[1] & 0x3F) << 6) | ($bytes[2] & 0x3F),
            default => (($bytes[0] & 0x07) << 18) | (($bytes[1] & 0x3F) << 12) | (($bytes[2] & 0x3F) << 6) | ($bytes[3] & 0x3F),
        };
    }
}
