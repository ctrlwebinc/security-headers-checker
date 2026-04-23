<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Tests\Feature;

use Illuminate\Support\Facades\Http;
use Ctrlwebinc\SecurityHeadersChecker\Tests\TestCase;

class SecurityHeadersApiTest extends TestCase
{
    public function test_analyze_endpoint_returns_success(): void
    {
        Http::fake(['*' => Http::response('', 200, [
            'Strict-Transport-Security' => 'max-age=31536000',
            'X-Content-Type-Options'    => 'nosniff',
        ])]);

        $response = $this->postJson(route('security-headers-checker.analyze'), [
            'url' => 'https://example.com',
        ]);

        $response->assertOk()
                 ->assertJsonStructure([
                     'success',
                     'data' => ['url', 'status_code', 'score', 'present', 'missing', 'insecure'],
                 ])
                 ->assertJson(['success' => true]);
    }

    public function test_analyze_endpoint_validates_url(): void
    {
        $response = $this->postJson(route('security-headers-checker.analyze'), [
            'url' => 'not-a-valid-url',
        ]);

        $response->assertUnprocessable()
                 ->assertJsonValidationErrors(['url']);
    }

    public function test_analyze_endpoint_requires_url(): void
    {
        $response = $this->postJson(route('security-headers-checker.analyze'), []);

        $response->assertUnprocessable()
                 ->assertJsonValidationErrors(['url']);
    }

    public function test_analyze_endpoint_returns_502_on_connection_error(): void
    {
        Http::fake(['*' => function () {
            throw new \Exception('Connection refused');
        }]);

        $response = $this->postJson(route('security-headers-checker.analyze'), [
            'url' => 'https://unreachable.example.com',
        ]);

        $response->assertStatus(502)
                 ->assertJson(['success' => false]);
    }

    public function test_analyze_endpoint_accepts_all_options(): void
    {
        Http::fake(['*' => Http::response('', 200, [])]);

        $response = $this->postJson(route('security-headers-checker.analyze'), [
            'url'              => 'https://example.com',
            'use_get'          => true,
            'disable_ssl'      => false,
            'cookies'          => 'session=abc',
            'headers'          => ['X-Custom' => 'value'],
            'show_information' => true,
            'show_caching'     => true,
            'show_deprecated'  => true,
        ]);

        $response->assertOk()->assertJson(['success' => true]);
    }

    public function test_score_is_included_in_response(): void
    {
        Http::fake(['*' => Http::response('', 200, [])]);

        $response = $this->postJson(route('security-headers-checker.analyze'), [
            'url' => 'https://example.com',
        ]);

        $response->assertOk()
                 ->assertJsonPath('data.score', 0);
    }
}
