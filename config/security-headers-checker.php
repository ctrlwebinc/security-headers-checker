<?php

return [

    /*
    |--------------------------------------------------------------------------
    | HTTP Routes
    |--------------------------------------------------------------------------
    | Enable or disable the package's built-in API routes.
    | When disabled, you can define your own routes using the controller or
    | the SecurityHeadersChecker facade directly.
    |
    | Route registered: POST /api/security-headers-checker/analyze
    */
    'routes' => [
        'enabled'    => env('SECURITY_HEADERS_CHECKER_ROUTES_ENABLED', true),
        'prefix'     => env('SECURITY_HEADERS_CHECKER_ROUTE_PREFIX', 'api/security-headers-checker'),
        'middleware' => ['api'],
    ],

    /*
    |--------------------------------------------------------------------------
    | HTTP Client Defaults
    |--------------------------------------------------------------------------
    */
    'http' => [
        'timeout'         => env('SECURITY_HEADERS_CHECKER_TIMEOUT', 15),
        'verify_ssl'      => env('SECURITY_HEADERS_CHECKER_VERIFY_SSL', true),
        'allow_redirects' => true,
        'use_get'         => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Security Headers Definition
    |--------------------------------------------------------------------------
    | null         = critical (must be present)
    | 'warning'    = best practice, absence triggers a warning
    | 'deprecated' = should NOT be present anymore
    */
    'security_headers' => [
        'Strict-Transport-Security'         => null,
        'X-Frame-Options'                   => null,
        'X-Content-Type-Options'            => null,
        'X-XSS-Protection'                  => null,
        'Content-Security-Policy'           => 'warning',
        'X-Permitted-Cross-Domain-Policies' => 'deprecated',
        'Referrer-Policy'                   => 'warning',
        'Expect-CT'                         => 'deprecated',
        'Permissions-Policy'                => 'warning',
        'Cross-Origin-Embedder-Policy'      => 'warning',
        'Cross-Origin-Resource-Policy'      => 'warning',
        'Cross-Origin-Opener-Policy'        => 'warning',
    ],

    /*
    |--------------------------------------------------------------------------
    | Informational Headers
    |--------------------------------------------------------------------------
    | Headers that may leak server information. Reported when --information
    | flag is used.
    */
    'information_headers' => [
        'X-Powered-By',
        'Server',
        'X-AspNet-Version',
        'X-AspNetMvc-Version',
    ],

    /*
    |--------------------------------------------------------------------------
    | Cache Headers
    |--------------------------------------------------------------------------
    */
    'cache_headers' => [
        'Cache-Control',
        'Pragma',
        'Last-Modified',
        'Expires',
        'ETag',
    ],

];
