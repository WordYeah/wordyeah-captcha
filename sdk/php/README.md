# WordYeah Captcha PHP SDK

Zero-dependency PHP 7.4+ / 8.4 server-side verification SDK for WordYeah Captcha.

## Quick Start

```php
<?php
use WordYeah\Captcha\Verifier;

$verifier = new Verifier('https://captcha.wuyan.org', getenv('WORDYEAH_SECRET'), [
    'sitekey' => 'sk_public_demo',
    'timeoutMs' => 5000,
    'failOpen' => false, // Set true for low-risk flows like comments; keep false for signup/payment.
]);

$l1 = Verifier::checkHoneypotAndTiming($_POST['website'] ?? '', (int) ($_POST['rendered_at_ms'] ?? 0));
if (!$l1['ok']) {
    http_response_code(400);
    exit('Rejected: ' . $l1['reason']);
}

$result = $verifier->verify($_POST['wordyeah-token'] ?? '', $_SERVER['REMOTE_ADDR'] ?? null);
if (!$result->success) {
    http_response_code(403);
    exit('Verification failed');
}
```

## 5-Minute Migration from Cloudflare Turnstile

Replace your Turnstile verification URL with `https://captcha.wuyan.org/v1/siteverify` or use `verifyTurnstileOrWordYeah()` during a gradual rollout:

```php
$result = $verifier->verifyTurnstileOrWordYeah(
    $_POST['wordyeah-token'] ?? $_POST['cf-turnstile-response'] ?? '',
    $_SERVER['REMOTE_ADDR'] ?? null,
    ['secret' => getenv('TURNSTILE_SECRET')]
);
```

## Running Tests

```bash
php -l sdk/php/src/VerifyResult.php
php -l sdk/php/src/Verifier.php
php -l sdk/php/tests/run.php
php sdk/php/tests/run.php
```
