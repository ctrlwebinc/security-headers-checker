<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Facades;

use Illuminate\Support\Facades\Facade;
use Ctrlwebinc\SecurityHeadersChecker\Services\SecurityHeadersService;

/**
 * @method static array analyze(string $url, array $options = [], bool $showInformation = false, bool $showCaching = false, bool $showDeprecated = false)
 * @method static int   score(array $result)
 *
 * @see SecurityHeadersService
 */
class SecurityHeadersChecker extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'security-headers-checker';
    }
}
