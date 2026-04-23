<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Services;

use Illuminate\Support\Facades\Http;

class SecurityHeadersService
{
    protected array $securityHeaders;
    protected array $informationHeaders;
    protected array $cacheHeaders;
    protected array $httpDefaults;

    public function __construct(array $config = [])
    {
        $this->securityHeaders    = $config['security_headers']    ?? $this->defaultSecurityHeaders();
        $this->informationHeaders = $config['information_headers'] ?? $this->defaultInformationHeaders();
        $this->cacheHeaders       = $config['cache_headers']       ?? $this->defaultCacheHeaders();
        $this->httpDefaults       = $config['http']                ?? [];
    }

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * Analyze the security headers of a given URL.
     *
     * @param  string $url
     * @param  array{
     *   use_get?: bool,
     *   disable_ssl?: bool,
     *   cookies?: string|null,
     *   headers?: array,
     *   proxy?: string|null
     * } $options
     * @param  bool $showInformation
     * @param  bool $showCaching
     * @param  bool $showDeprecated
     *
     * @return array{
     *   url: string,
     *   status_code: int|null,
     *   present: list<array{header:string,value:string,flag:string|null}>,
     *   missing: list<array{header:string,flag:string|null}>,
     *   insecure: list<array{header:string,value:string,reason:string}>,
     *   deprecated: list<array{header:string,value:string}>,
     *   information: list<array{header:string,value:string}>,
     *   caching: list<array{header:string,value:string}>,
     *   raw_headers: array<string,string>,
     *   error: string|null
     * }
     */
    public function analyze(
        string $url,
        array  $options = [],
        bool   $showInformation = false,
        bool   $showCaching = false,
        bool   $showDeprecated = false
    ): array {
        $result = [
            'url'         => $url,
            'status_code' => null,
            'present'     => [],
            'missing'     => [],
            'insecure'    => [],
            'deprecated'  => [],
            'information' => [],
            'caching'     => [],
            'raw_headers' => [],
            'error'       => null,
        ];

        try {
            $headers = $this->fetchHeaders($url, $options);
        } catch (\Throwable $e) {
            $result['error'] = $e->getMessage();
            return $result;
        }

        $result['status_code'] = $headers['_status_code'];
        unset($headers['_status_code']);

        $normalized = array_change_key_case($headers, CASE_LOWER);
        $result['raw_headers'] = $normalized;

        // If CSP contains frame-ancestors, X-Frame-Options is redundant
        $secHeaders = $this->securityHeaders;
        if (
            isset($normalized['content-security-policy']) &&
            str_contains(strtolower($normalized['content-security-policy']), 'frame-ancestors')
        ) {
            unset($secHeaders['X-Frame-Options']);
        }

        foreach ($secHeaders as $header => $flag) {
            $lower = strtolower($header);

            if (array_key_exists($lower, $normalized)) {
                $value = $normalized[$lower];

                if ($flag === 'deprecated') {
                    if ($showDeprecated) {
                        $result['deprecated'][] = ['header' => $header, 'value' => $value];
                    }
                    continue;
                }

                if ($this->isInsecure($lower, $value)) {
                    $result['insecure'][] = [
                        'header' => $header,
                        'value'  => $value,
                        'reason' => $this->insecureReason($lower, $value),
                    ];
                } else {
                    $result['present'][] = ['header' => $header, 'value' => $value, 'flag' => $flag];
                }
            } else {
                if ($flag !== 'deprecated') {
                    $result['missing'][] = ['header' => $header, 'flag' => $flag];
                }
            }
        }

        if ($showInformation) {
            foreach ($this->informationHeaders as $header) {
                $lower = strtolower($header);
                if (isset($normalized[$lower])) {
                    $result['information'][] = ['header' => $header, 'value' => $normalized[$lower]];
                }
            }
        }

        if ($showCaching) {
            foreach ($this->cacheHeaders as $header) {
                $lower = strtolower($header);
                if (isset($normalized[$lower])) {
                    $result['caching'][] = ['header' => $header, 'value' => $normalized[$lower]];
                }
            }
        }

        return $result;
    }

    /**
     * Compute a security score (0–100) from an analysis result.
     */
    public function score(array $result): int
    {
        $critical = array_filter(
            $this->securityHeaders,
            fn($flag) => $flag !== 'deprecated'
        );

        $total = count($critical);
        if ($total === 0) {
            return 0;
        }

        $present = collect($result['present'])
            ->pluck('header')
            ->map(fn($h) => strtolower($h))
            ->all();

        $presentCount = count(array_filter(
            array_keys($critical),
            fn($h) => in_array(strtolower($h), $present, true)
        ));

        $penalty = count($result['insecure']) * 10;

        return max(0, (int) round(($presentCount / $total) * 100) - $penalty);
    }

    // -------------------------------------------------------------------------
    // HTTP fetching
    // -------------------------------------------------------------------------

    /**
     * @throws \Throwable
     */
    protected function fetchHeaders(string $url, array $options): array
    {
        $useGet    = $options['use_get']     ?? $this->httpDefaults['use_get']      ?? false;
        $verifySsl = !($options['disable_ssl'] ?? !($this->httpDefaults['verify_ssl'] ?? true));
        $cookies   = $options['cookies']     ?? null;
        $extraHdrs = $options['headers']     ?? [];
        $proxy     = $options['proxy']       ?? null;
        $timeout   = $this->httpDefaults['timeout'] ?? 15;

        $client = Http::withOptions([
            'verify'          => $verifySsl,
            'allow_redirects' => $this->httpDefaults['allow_redirects'] ?? true,
            'proxy'           => $proxy,
            'timeout'         => $timeout,
        ]);

        if ($cookies) {
            $client = $client->withHeaders(['Cookie' => $cookies]);
        }

        if (!empty($extraHdrs)) {
            $client = $client->withHeaders($extraHdrs);
        }

        $response = $useGet ? $client->get($url) : $client->head($url);

        // Fallback HEAD → GET (some servers reject HEAD)
        if ($response->failed() && !$useGet) {
            $response = $client->get($url);
        }

        $flat = [];
        foreach ($response->headers() as $name => $values) {
            $flat[$name] = is_array($values) ? implode(', ', $values) : $values;
        }

        $flat['_status_code'] = $response->status();

        return $flat;
    }

    // -------------------------------------------------------------------------
    // Insecure detection
    // -------------------------------------------------------------------------

    protected function isInsecure(string $lower, string $value): bool
    {
        return match ($lower) {
            'strict-transport-security' => str_contains(strtolower($value), 'max-age=0'),
            'x-xss-protection'          => !str_contains(strtolower($value), 'report=')
                                            && in_array(trim($value), ['0', '1', '1; mode=block'], true),
            'x-frame-options'           => !in_array(strtoupper(trim($value)), ['DENY', 'SAMEORIGIN'], true),
            'x-content-type-options'    => strtolower(trim($value)) !== 'nosniff',
            default                     => false,
        };
    }

    protected function insecureReason(string $lower, string $value): string
    {
        return match ($lower) {
            'strict-transport-security' => 'max-age=0 disables HSTS protection.',
            'x-xss-protection'          => "Value '{$value}' is not the recommended '1; mode=block'.",
            'x-frame-options'           => "Value '{$value}' is not DENY or SAMEORIGIN.",
            'x-content-type-options'    => "Value '{$value}' should be 'nosniff'.",
            default                     => "Insecure value: {$value}",
        };
    }

    // -------------------------------------------------------------------------
    // Defaults (used when no config is injected)
    // -------------------------------------------------------------------------

    protected function defaultSecurityHeaders(): array
    {
        return [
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
        ];
    }

    protected function defaultInformationHeaders(): array
    {
        return ['X-Powered-By', 'Server', 'X-AspNet-Version', 'X-AspNetMvc-Version'];
    }

    protected function defaultCacheHeaders(): array
    {
        return ['Cache-Control', 'Pragma', 'Last-Modified', 'Expires', 'ETag'];
    }
}
