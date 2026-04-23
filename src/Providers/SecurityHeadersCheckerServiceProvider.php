<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Providers;

use Illuminate\Support\ServiceProvider;
use Ctrlwebinc\SecurityHeadersChecker\Console\Commands\SecurityHeadersCheckCommand;
use Ctrlwebinc\SecurityHeadersChecker\Services\SecurityHeadersService;

class SecurityHeadersCheckerServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/security-headers-checker.php', 'security-headers-checker');

        $this->app->singleton(SecurityHeadersService::class, function ($app) {
            return new SecurityHeadersService($app['config']->get('security-headers-checker'));
        });

        $this->app->alias(SecurityHeadersService::class, 'security-headers-checker');
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__ . '/../../config/security-headers-checker.php' => config_path('security-headers-checker.php'),
        ], 'security-headers-checker-config');

        $this->publishes([
            __DIR__ . '/../../routes/security-headers-checker.php' => base_path('routes/security-headers-checker.php'),
        ], 'security-headers-checker-routes');

        if ($this->app['config']->get('security-headers-checker.routes.enabled', true)) {
            $this->loadRoutesFrom(__DIR__.'/../../routes/api.php');
        }

        if ($this->app->runningInConsole()) {
            $this->commands([
                SecurityHeadersCheckCommand::class,
            ]);
        }
    }
}
