<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Console\Commands;

use Illuminate\Console\Command;
use Ctrlwebinc\SecurityHeadersChecker\Services\SecurityHeadersService;

class SecurityHeadersCheckCommand extends Command
{
    protected $signature = 'security-headers:check
        {url                  : Target URL to check}
        {--p|port=            : Custom port to connect to}
        {--c|cookie=          : Set cookies for the request}
        {--a|add-header=*     : Add a custom header, e.g. "Authorization: Bearer token"}
        {--d|disable-ssl      : Disable SSL/TLS certificate validation}
        {--g|use-get          : Use GET method instead of HEAD}
        {--j|json             : Print results in JSON format}
        {--i|information      : Display informational headers (Server, X-Powered-By, etc.)}
        {--x|caching          : Display caching headers}
        {--k|deprecated       : Display deprecated headers}
        {--proxy=             : Set a proxy URL (e.g. http://127.0.0.1:8080)}';

    protected $description = 'Check HTTP security headers on a web server';

    public function __construct(protected SecurityHeadersService $service)
    {
        parent::__construct();
    }

    public function handle(): int
    {
        $url = $this->resolveUrl($this->argument('url'), $this->option('port'));

        $options = [
            'use_get'     => (bool) $this->option('use-get'),
            'disable_ssl' => (bool) $this->option('disable-ssl'),
            'cookies'     => $this->option('cookie'),
            'headers'     => $this->parseHeaders((array) $this->option('add-header')),
            'proxy'       => $this->option('proxy'),
        ];

        $showInfo    = (bool) $this->option('information');
        $showCaching = (bool) $this->option('caching');
        $showDep     = (bool) $this->option('deprecated');
        $asJson      = (bool) $this->option('json');

        if (!$asJson) {
            $this->printBanner();
        }

        $result = $this->service->analyze($url, $options, $showInfo, $showCaching, $showDep);
        $score  = $this->service->score($result);

        if ($asJson) {
            $this->line(json_encode(array_merge($result, ['score' => $score]), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            return $result['error'] ? self::FAILURE : self::SUCCESS;
        }

        if ($result['error']) {
            $this->error('[ERROR] ' . $result['error']);
            return self::FAILURE;
        }

        $this->printResult($result, $score, $showDep, $showInfo, $showCaching);

        return self::SUCCESS;
    }

    // -------------------------------------------------------------------------
    // Output helpers
    // -------------------------------------------------------------------------

    protected function printResult(array $result, int $score, bool $showDep, bool $showInfo, bool $showCaching): void
    {
        $this->line('');
        $this->info("Target : {$result['url']}");
        $this->line("Status : HTTP {$result['status_code']}");
        $this->line('');

        $this->section('green', 'Headers present', $result['present'], function (array $h) {
            $flag = $h['flag'] === 'warning' ? ' <fg=yellow>[warning]</>' : '';
            $this->line("<fg=green>[+]</> {$h['header']}: {$h['value']}{$flag}");
        });

        $this->section('red', 'Headers missing', $result['missing'], function (array $h) {
            $note = $h['flag'] === 'warning' ? ' <fg=yellow>(best practice)</>' : '';
            $this->line("<fg=red>[-]</> {$h['header']}{$note}");
        });

        $this->section('red', 'Insecure headers', $result['insecure'], function (array $h) {
            $this->line("<fg=red>[!]</> {$h['header']}: {$h['value']}");
            $this->line("    <fg=yellow>↳ {$h['reason']}</>");
        });

        if ($showDep) {
            $this->section('yellow', 'Deprecated headers', $result['deprecated'], function (array $h) {
                $this->line("<fg=yellow>[~]</> {$h['header']}: {$h['value']}");
            });
        }

        if ($showInfo) {
            $this->section('cyan', 'Informational headers', $result['information'], function (array $h) {
                $this->line("<fg=cyan>[i]</> {$h['header']}: {$h['value']}");
            });
        }

        if ($showCaching) {
            $this->section('blue', 'Caching headers', $result['caching'], function (array $h) {
                $this->line("<fg=blue>[c]</> {$h['header']}: {$h['value']}");
            });
        }

        $color = match (true) {
            $score >= 70 => 'green',
            $score >= 40 => 'yellow',
            default      => 'red',
        };

        $this->line('------------------------------------------------------');
        $this->line(" Security Score : <fg={$color};options=bold>{$score}/100</>");
        $this->line('------------------------------------------------------');
        $this->line('');
    }

    protected function section(string $color, string $title, array $items, \Closure $render): void
    {
        if (empty($items)) {
            return;
        }
        $this->line("<fg={$color}>------------------------------------------------------</>");
        $this->line("<fg={$color}> {$title}</>");
        $this->line("<fg={$color}>------------------------------------------------------</>");
        foreach ($items as $item) {
            $render($item);
        }
        $this->line('');
    }

    protected function printBanner(): void
    {
        $this->line('');
        $this->line('======================================================');
        $this->line(' > security-headers-checker by ctrlwebinc             ');
        $this->line('------------------------------------------------------');
        $this->line(' Simple tool to check security headers on a webserver ');
        $this->line('======================================================');
        $this->line('');
    }

    // -------------------------------------------------------------------------
    // Input helpers
    // -------------------------------------------------------------------------

    protected function resolveUrl(string $url, ?string $port): string
    {
        if (!str_starts_with($url, 'http://') && !str_starts_with($url, 'https://')) {
            $url = 'https://' . $url;
        }

        if ($port) {
            $parsed = parse_url($url);
            $url    = ($parsed['scheme'] ?? 'https') . '://'
                    . ($parsed['host'] ?? '')
                    . ':' . $port
                    . ($parsed['path'] ?? '/');
        }

        return $url;
    }

    protected function parseHeaders(array $raw): array
    {
        $parsed = [];
        foreach ($raw as $header) {
            if (str_contains($header, ':')) {
                [$name, $value] = explode(':', $header, 2);
                $parsed[trim($name)] = trim($value);
            }
        }
        return $parsed;
    }
}
