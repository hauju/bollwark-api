<?php

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

Route::view('/contact', 'contact');
Route::post('/contact', function (Request $request) {
    $message = $request->input('message');
    if (!is_string($message) || trim($message) === '') {
        return back()->withErrors(['message' => 'Enter a message.']);
    }
    $token = $request->input('captcha-token');
    if (!is_string($token) || trim($token) === '') {
        return back()->withInput(['message' => $message])
            ->withErrors(['captcha-token' => 'Complete the CAPTCHA.']);
    }
    $secret = config('bollwark.secret');
    abort_unless(is_string($secret) && $secret !== '', 503);
    try {
        $response = Http::withToken($secret)->withoutRedirecting()->timeout(5)
            ->post('https://api.bollwark.eu/v1/verify', ['token' => $token]);
    } catch (ConnectionException $e) {
        abort(503, 'Verification unavailable. Try again.');
    }
    abort_if($response->serverError() || $response->status() === 429, 503);
    if (!$response->successful() || $response->json('success') !== true) {
        return back()->withInput(['message' => $message])
            ->withErrors(['captcha-token' => 'Please verify again.']);
    }
    // Deliver the message here. Keep challenge_id with the record for later feedback.
    return response('Verified');
});
