<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Http\Controllers;

use Illuminate\Routing\Controller;
use Illuminate\Http\JsonResponse;
use Ctrlwebinc\SecurityHeadersChecker\Http\Requests\AnalyzeRequest;
use Ctrlwebinc\SecurityHeadersChecker\Services\SecurityHeadersService;

class SecurityHeadersController extends Controller
{
    public function __construct(protected SecurityHeadersService $service)
    {
    }

    /**
     * POST /api/security-headers-checker/analyze
     *
     * Analyze the security headers of a target URL.
     *
     * @bodyParam url              string required  Target URL. Example: https://example.com
     * @bodyParam use_get          boolean          Use GET instead of HEAD. Default: false
     * @bodyParam disable_ssl      boolean          Skip SSL verification. Default: false
     * @bodyParam cookies          string           Cookie header value.
     * @bodyParam headers          object           Additional request headers.
     * @bodyParam proxy            string           Proxy URL.
     * @bodyParam show_information boolean          Include informational headers. Default: false
     * @bodyParam show_caching     boolean          Include caching headers. Default: false
     * @bodyParam show_deprecated  boolean          Include deprecated headers. Default: false
     */
    public function analyze(AnalyzeRequest $request): JsonResponse
    {
        $result = $this->service->analyze(
            url: $request->input('url'),
            options: $request->toOptions(),
            showInformation: $request->boolean('show_information'),
            showCaching: $request->boolean('show_caching'),
            showDeprecated: $request->boolean('show_deprecated'),
        );

        if ($result['error'] !== null) {
            return response()->json([
                'success' => false,
                'message' => 'Could not reach the target URL.',
                'error'   => $result['error'],
            ], 502);
        }

        unset($result['raw_headers']);

        return response()->json([
            'success' => true,
            'data'    => array_merge($result, [
                'score' => $this->service->score($result),
            ]),
        ]);
    }
}
