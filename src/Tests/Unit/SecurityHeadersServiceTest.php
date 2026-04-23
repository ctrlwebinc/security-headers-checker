<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Tests\Unit;

use Illuminate\Support\Facades\Http;
use Ctrlwebinc\SecurityHeadersChecker\Services\SecurityHeadersService;
use Ctrlwebinc\SecurityHeadersChecker\Tests\TestCase;

class SecurityHeadersServiceTest extends TestCase
{
    private SecurityHeadersService $service;

    protected function setUp(): void
    {
        parent::setUp();
        $this->service = $this->app->make(SecurityHeadersService::class);
    }

    // -------------------------------------------------------------------------
    // analyze()
    // -------------------------------------------------------------------------

    public function test_all_critical_headers_present_and_secure(): void
    {
        Http::fake(['*' => Http::response('', 200, $this->allSecureHeaders())]);

        $result = $this->service->analyze('https://example.com');

        $this->assertNull($result['error']);
        $this->assertEmpty($result['missing']);
        $this->assertEmpty($result['insecure']);
        $this->assertNotEmpty($result['present']);
    }

    public function test_missing_headers_are_detected(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'X-Content-Type-Options' => 'nosniff',
        ])]);

        $result  = $this->service->analyze('https://example.com');
        $missing = array_column($result['missing'], 'header');

        $this->assertContains('Strict-Transport-Security', $missing);
        $this->assertContains('X-Frame-Options', $missing);
        $this->assertNotContains('X-Content-Type-Options', $missing);
    }

    public function test_insecure_hsts_max_age_zero(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Strict-Transport-Security' => 'max-age=0',
        ])]);

        $result   = $this->service->analyze('https://example.com');
        $insecure = array_column($result['insecure'], 'header');

        $this->assertContains('Strict-Transport-Security', $insecure);
    }

    public function test_insecure_x_frame_options_invalid_value(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'X-Frame-Options' => 'ALLOWALL',
        ])]);

        $result   = $this->service->analyze('https://example.com');
        $insecure = array_column($result['insecure'], 'header');

        $this->assertContains('X-Frame-Options', $insecure);
    }

    public function test_insecure_x_content_type_options_wrong_value(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'X-Content-Type-Options' => 'sniff',
        ])]);

        $result   = $this->service->analyze('https://example.com');
        $insecure = array_column($result['insecure'], 'header');

        $this->assertContains('X-Content-Type-Options', $insecure);
    }

    public function test_csp_frame_ancestors_removes_x_frame_options_from_missing(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'",
        ])]);

        $result  = $this->service->analyze('https://example.com');
        $missing = array_column($result['missing'], 'header');

        $this->assertNotContains('X-Frame-Options', $missing);
    }

    public function test_information_headers_hidden_by_default(): void
    {
        Http::fake(['*' => Http::response('', 200, ['Server' => 'Apache/2.4'])]);

        $result = $this->service->analyze('https://example.com');

        $this->assertEmpty($result['information']);
    }

    public function test_information_headers_shown_when_requested(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Server'       => 'Apache/2.4',
            'X-Powered-By' => 'PHP/8.5',
        ])]);

        $result = $this->service->analyze('https://example.com', [], true);
        $info   = array_column($result['information'], 'header');

        $this->assertContains('Server', $info);
        $this->assertContains('X-Powered-By', $info);
    }

    public function test_caching_headers_shown_when_requested(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Cache-Control' => 'no-store',
            'ETag'          => '"abc123"',
        ])]);

        $result  = $this->service->analyze('https://example.com', [], false, true);
        $caching = array_column($result['caching'], 'header');

        $this->assertContains('Cache-Control', $caching);
        $this->assertContains('ETag', $caching);
    }

    public function test_deprecated_headers_shown_when_requested(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Expect-CT' => 'max-age=86400, enforce',
        ])]);

        $result = $this->service->analyze('https://example.com', [], false, false, true);

        $this->assertNotEmpty($result['deprecated']);
        $this->assertEquals('Expect-CT', $result['deprecated'][0]['header']);
    }

    public function test_deprecated_headers_not_in_missing(): void
    {
        Http::fake(['*' => Http::response('', 200, [])]);

        $result  = $this->service->analyze('https://example.com');
        $missing = array_column($result['missing'], 'header');

        $this->assertNotContains('Expect-CT', $missing);
        $this->assertNotContains('X-Permitted-Cross-Domain-Policies', $missing);
    }

    public function test_error_returned_on_connection_failure(): void
    {
        Http::fake(['*' => function () {
            throw new \Exception('Connection refused');
        }]);

        $result = $this->service->analyze('https://unreachable.example.com');

        $this->assertNotNull($result['error']);
        $this->assertNull($result['status_code']);
    }

    // -------------------------------------------------------------------------
    // score()
    // -------------------------------------------------------------------------

    public function test_score_is_100_with_all_headers(): void
    {
        Http::fake(['*' => Http::response('', 200, $this->allSecureHeaders())]);

        $result = $this->service->analyze('https://example.com');
        $score  = $this->service->score($result);

        $this->assertEquals(100, $score);
    }

    public function test_score_is_0_with_no_headers(): void
    {
        Http::fake(['*' => Http::response('', 200, [])]);

        $result = $this->service->analyze('https://example.com');
        $score  = $this->service->score($result);

        $this->assertEquals(0, $score);
    }

    public function test_score_decreases_with_insecure_headers(): void
    {
        Http::fake(['*' => Http::response('', 200, array_merge($this->allSecureHeaders(), [
            'Strict-Transport-Security' => 'max-age=0',
        ]))]);

        $result = $this->service->analyze('https://example.com');
        $score  = $this->service->score($result);

        $this->assertLessThan(100, $score);
    }

    public function test_score_never_goes_below_zero(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Strict-Transport-Security' => 'max-age=0',
            'X-Frame-Options'           => 'ALLOWALL',
            'X-Content-Type-Options'    => 'wrong',
        ])]);

        $result = $this->service->analyze('https://example.com');
        $score  = $this->service->score($result);

        $this->assertGreaterThanOrEqual(0, $score);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function allSecureHeaders(): array
    {
        return [
            'Strict-Transport-Security'    => 'max-age=31536000; includeSubDomains',
            'X-Frame-Options'              => 'DENY',
            'X-Content-Type-Options'       => 'nosniff',
            'X-XSS-Protection'             => '1; mode=block',
            'Content-Security-Policy'      => "default-src 'self'",
            'Referrer-Policy'              => 'no-referrer',
            'Permissions-Policy'           => 'geolocation=()',
            'Cross-Origin-Embedder-Policy' => 'require-corp',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'Cross-Origin-Opener-Policy'   => 'same-origin',
        ];
    }
}
