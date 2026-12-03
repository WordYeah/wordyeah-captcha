<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/VerifyResult.php';
require_once __DIR__ . '/../src/Verifier.php';

use WordYeah\Captcha\Verifier;
use WordYeah\Captcha\VerifyResult;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $label): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

function assertSame($expected, $actual, string $label): void
{
    assertTrue($expected === $actual, $label . ' (expected=' . json_encode($expected) . ', actual=' . json_encode($actual) . ')');
}

// Start a local PHP mock server for real HTTP end-to-end tests.
$mockRouter = sys_get_temp_dir() . '/wordyeah_php_mock_' . getmypid() . '.php';
$routerCode = <<<'PHP'
<?php
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$raw = file_get_contents('php://input') ?: '';
$contentType = $_SERVER['CONTENT_TYPE'] ?? '';
header('Content-Type: application/json');

if ($uri === '/v1/siteverify') {
    parse_str($raw, $form);
    $token = $form['response'] ?? '';
    if ($token === 'valid-token') {
        echo json_encode([
            'success' => true,
            'challenge_ts' => '2026-12-03T08:00:00Z',
            'hostname' => 'captcha.example.com',
            'sitekey' => $form['sitekey'] ?? 'sk_demo',
            'score' => 0.95,
            'difficulty' => 4,
            'provider' => 'altcha-sha256-v1',
            'error-codes' => [],
        ]);
        exit;
    }
    if ($token === 'reject-token') {
        echo json_encode([
            'success' => false,
            'error-codes' => ['timeout-or-duplicate'],
            'reason' => 'duplicate token with secret ' . ($form['secret'] ?? ''),
        ]);
        exit;
    }
    if ($token === 'slow-token') {
        usleep(450000);
        echo json_encode(['success' => true]);
        exit;
    }
    if ($token === 'server-500') {
        http_response_code(503);
        echo json_encode(['error' => 'unavailable']);
        exit;
    }
    http_response_code(403);
    echo json_encode(['success' => false, 'error-codes' => ['invalid-input-secret']]);
    exit;
}

if ($uri === '/v1/public/challenge/verify') {
    $data = json_decode($raw, true);
    if (is_array($data) && ($data['token'] ?? '') === 'wy_valid_json') {
        echo json_encode([
            'success' => true,
            'verified' => true,
            'challenge_ts' => '2026-12-03T08:01:00Z',
            'hostname' => 'captcha.example.com',
            'sitekey' => 'sk_json',
            'difficulty' => 5,
            'provider' => 'cap-sha256-v1',
            'error-codes' => [],
        ]);
        exit;
    }
    echo json_encode(['success' => false, 'error-codes' => ['invalid-solution']]);
    exit;
}

if ($uri === '/turnstile/siteverify') {
    parse_str($raw, $form);
    echo json_encode([
        'success' => ($form['response'] ?? '') === '0.turnstile-token',
        'hostname' => 'captcha.example.com',
        'challenge_ts' => '2026-12-03T08:02:00Z',
        'error-codes' => ($form['response'] ?? '') === '0.turnstile-token' ? [] : ['invalid-input-response'],
    ]);
    exit;
}

http_response_code(404);
echo json_encode(['error' => 'not-found']);
PHP;

file_put_contents($mockRouter, $routerCode);

// Pick a free loopback port.
$sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$addr = stream_socket_get_name($sock, false);
fclose($sock);
$parts = explode(':', $addr);
$port = (int) end($parts);

$cmd = escapeshellcmd(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' ' . escapeshellarg($mockRouter);
$proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);

register_shutdown_function(static function () use ($proc, $pipes, $mockRouter): void {
    foreach ($pipes as $p) {
        if (is_resource($p)) {
            fclose($p);
        }
    }
    if (is_resource($proc)) {
        proc_terminate($proc);
        proc_close($proc);
    }
    @unlink($mockRouter);
});

// Wait for server readiness.
$ready = false;
for ($i = 0; $i < 40; $i++) {
    $fp = @fsockopen('127.0.0.1', $port, $e1, $e2, 0.1);
    if ($fp !== false) {
        fclose($fp);
        $ready = true;
        break;
    }
    usleep(50000);
}
assertTrue($ready, 'Local PHP mock server started');

$baseUrl = 'http://127.0.0.1:' . $port;
$secret = 'wy_secret_super_sensitive_999';

// 1. /v1/siteverify success
$v = new Verifier($baseUrl, $secret, ['sitekey' => 'sk_demo', 'timeoutMs' => 2000]);
$r = $v->verify('valid-token', '203.0.113.10');
assertSame(true, $r->success, 'siteverify success');
assertSame(false, $r->degraded, 'siteverify not degraded');
assertSame('2026-12-03T08:00:00Z', $r->challengeTs, 'siteverify challengeTs');
assertSame('captcha.example.com', $r->hostname, 'siteverify hostname');
assertSame('sk_demo', $r->sitekey, 'siteverify sitekey');
assertSame(0.95, $r->score, 'siteverify score');
assertSame(4, $r->difficulty, 'siteverify difficulty');

// 2. /v1/public/challenge/verify JSON success
$vJson = new Verifier($baseUrl . '/v1/public/challenge/verify', $secret, ['sitekey' => 'sk_json']);
$rJson = $vJson->verify('wy_valid_json', '203.0.113.11');
assertSame(true, $rJson->success, 'challenge/verify JSON success');
assertSame(5, $rJson->difficulty, 'challenge/verify difficulty');
assertSame('cap-sha256-v1', $rJson->provider, 'challenge/verify provider');

// 3. Explicit rejection NEVER fails open even when failOpen=true, and secret is redacted
$vOpen = new Verifier($baseUrl, $secret, ['failOpen' => true, 'timeoutMs' => 2000]);
$rReject = $vOpen->verify('reject-token');
assertSame(false, $rReject->success, 'explicit rejection never fails open');
assertSame(false, $rReject->degraded, 'explicit rejection not degraded');
assertSame(['timeout-or-duplicate'], $rReject->errorCodes, 'explicit rejection errorCodes');
assertTrue(strpos(json_encode($rReject->toArray()), $secret) === false, 'secret never leaked in VerifyResult');
assertTrue(strpos(print_r($vOpen, true), $secret) === false, 'secret never leaked in debugInfo');

// 4. HTTP 403 explicit rejection never fails open
$r403 = $vOpen->verify('bad-secret-trigger');
assertSame(false, $r403->success, 'HTTP 403 never fails open');
assertSame(false, $r403->degraded, 'HTTP 403 not degraded');

// 5. HTTP 5xx fail-closed vs fail-open
$r503Closed = $v->verify('server-500');
assertSame(false, $r503Closed->success, 'HTTP 503 fail-closed');
assertSame(false, $r503Closed->degraded, 'HTTP 503 fail-closed not degraded');
assertSame(['http-5xx'], $r503Closed->errorCodes, 'HTTP 503 error code');

$r503Open = $vOpen->verify('server-500');
assertSame(true, $r503Open->success, 'HTTP 503 fail-open degrades to success');
assertSame(true, $r503Open->degraded, 'HTTP 503 fail-open sets degraded=true');
assertSame(['http-5xx'], $r503Open->errorCodes, 'HTTP 503 fail-open preserves error code');

// 6. Timeout fail-closed vs fail-open
$vFastClosed = new Verifier($baseUrl, $secret, ['timeoutMs' => 120, 'failOpen' => false]);
$rTimeoutClosed = $vFastClosed->verify('slow-token');
assertSame(false, $rTimeoutClosed->success, 'timeout fail-closed');
assertSame(false, $rTimeoutClosed->degraded, 'timeout fail-closed not degraded');

$vFastOpen = new Verifier($baseUrl, $secret, ['timeoutMs' => 120, 'failOpen' => true]);
$rTimeoutOpen = $vFastOpen->verify('slow-token');
assertSame(true, $rTimeoutOpen->success, 'timeout fail-open succeeds');
assertSame(true, $rTimeoutOpen->degraded, 'timeout fail-open sets degraded=true');

// 7. Empty token never fails open
$rEmpty = $vOpen->verify('   ');
assertSame(false, $rEmpty->success, 'empty token rejected even with failOpen');
assertSame(false, $rEmpty->degraded, 'empty token not degraded');

// 8. Dual-mode verifyTurnstileOrWordYeah
$rDualTs = $v->verifyTurnstileOrWordYeah('0.turnstile-token', '203.0.113.12', [
    'endpoint' => $baseUrl . '/turnstile/siteverify',
    'secret' => 'ts_secret_123',
]);
assertSame(true, $rDualTs->success, 'dual-mode routes Turnstile token');
assertSame('turnstile', $rDualTs->provider, 'dual-mode sets turnstile provider');

$rDualWy = $vJson->verifyTurnstileOrWordYeah('wy_valid_json', '203.0.113.12', [
    'endpoint' => $baseUrl . '/turnstile/siteverify',
    'secret' => 'ts_secret_123',
]);
assertSame(true, $rDualWy->success, 'dual-mode routes WordYeah token');
assertSame('cap-sha256-v1', $rDualWy->provider, 'dual-mode keeps WordYeah provider');

// 9. L1 honeypot & timing helper
$l1Ok = Verifier::checkHoneypotAndTiming('', 1000, 800, 2000);
assertSame(true, $l1Ok['ok'], 'L1 valid submission');
$l1Hp = Verifier::checkHoneypotAndTiming('bot@spam.invalid', 1000, 800, 2000);
assertSame(false, $l1Hp['ok'], 'L1 honeypot rejects');
assertSame('honeypot-filled', $l1Hp['reason'], 'L1 honeypot reason');
$l1Fast = Verifier::checkHoneypotAndTiming('', 1500, 800, 2000);
assertSame(false, $l1Fast['ok'], 'L1 fast submit rejects');
assertSame('submitted-too-fast', $l1Fast['reason'], 'L1 fast submit reason');

echo "\nSummary: {$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
