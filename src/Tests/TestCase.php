<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Tests;

use Orchestra\Testbench\TestCase as OrchestraTestCase;
use Ctrlwebinc\SecurityHeadersChecker\SecurityHeadersCheckerServiceProvider;

abstract class TestCase extends OrchestraTestCase
{
    protected function getPackageProviders($app): array
    {
        return [SecurityHeadersCheckerServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return [
            'SecurityHeadersChecker' => \Ctrlwebinc\SecurityHeadersChecker\Facades\SecurityHeadersChecker::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('security-headers-checker.routes.enabled', true);
    }
}
