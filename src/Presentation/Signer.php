<?php

declare(strict_types=1);

namespace SignerPHP\PdfSigner\Presentation;

use SignerPHP\PdfSigner\Application\Service\PdfProtectionService;
use SignerPHP\PdfSigner\Application\Service\PdfSignatureValidationService;
use SignerPHP\PdfSigner\Application\Service\PdfSigningService;
use SignerPHP\PdfSigner\Application\Service\TimestampService;
use SignerPHP\PdfSigner\Infrastructure\Legacy\OpenSslCertificateValidator;
use SignerPHP\PdfSigner\Infrastructure\Legacy\OpenSslPkcs12Reader;
use SignerPHP\PdfSigner\Infrastructure\Native\NativePdfProtectionEngine;
use SignerPHP\PdfSigner\Infrastructure\Native\NativePdfSignatureValidationEngine;
use SignerPHP\PdfSigner\Infrastructure\Native\NativePdfSigningEngine;

final class Signer
{
    public static function signer(bool $allowLegacyPkcs12 = false): SignerBuilder
    {
        $signingService = new PdfSigningService(
            new OpenSslCertificateValidator(new OpenSslPkcs12Reader($allowLegacyPkcs12)),
            new NativePdfSigningEngine,
        );
        $protectionService = new PdfProtectionService(new NativePdfProtectionEngine);

        return SignerBuilder::new($signingService, $protectionService);
    }

    /**
     * Read or normalize PKCS#12 archives with the same policy as signer().
     */
    public static function pkcs12(bool $allowLegacyPkcs12 = false): Pkcs12Reader
    {
        return new Pkcs12Reader($allowLegacyPkcs12);
    }

    public static function externalSigner(): ExternalSignerBuilder
    {
        return ExternalSignerBuilder::new();
    }

    public static function protection(): PdfProtectionBuilder
    {
        $service = new PdfProtectionService(new NativePdfProtectionEngine);

        return PdfProtectionBuilder::new($service);
    }

    public static function validation(): PdfSignatureValidatorBuilder
    {
        $service = new PdfSignatureValidationService(new NativePdfSignatureValidationEngine);

        return PdfSignatureValidatorBuilder::new($service);
    }

    public static function timestamp(): TimestampBuilder
    {
        return TimestampBuilder::new(new TimestampService);
    }
}
