<?php

namespace Ctrlwebinc\SecurityHeadersChecker\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class AnalyzeRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'url'              => ['required', 'url', 'max:2048'],
            'use_get'          => ['boolean'],
            'disable_ssl'      => ['boolean'],
            'cookies'          => ['nullable', 'string', 'max:4096'],
            'headers'          => ['nullable', 'array'],
            'headers.*'        => ['string'],
            'proxy'            => ['nullable', 'url'],
            'show_information' => ['boolean'],
            'show_caching'     => ['boolean'],
            'show_deprecated'  => ['boolean'],
        ];
    }

    public function toOptions(): array
    {
        return [
            'use_get'     => $this->boolean('use_get'),
            'disable_ssl' => $this->boolean('disable_ssl'),
            'cookies'     => $this->input('cookies'),
            'headers'     => $this->input('headers', []),
            'proxy'       => $this->input('proxy'),
        ];
    }
}
