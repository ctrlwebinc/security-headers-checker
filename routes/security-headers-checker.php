<?php

use Illuminate\Support\Facades\Route;
use Ctrlwebinc\SecurityHeadersChecker\Http\Controllers\SecurityHeadersController;

Route::prefix(config('security-headers-checker.routes.prefix', 'security-headers-checker'))
    ->middleware(config('security-headers-checker.routes.middleware', ['api']))
    ->as('security-headers-checker.')
    ->group(function () {
        Route::post('/analyze', [SecurityHeadersController::class, 'analyze'])
            ->name('analyze');
    });