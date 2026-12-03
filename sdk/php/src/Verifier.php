<?php

declare(strict_types=1);

namespace WordYeah\Captcha;

final class Verifier
{
    public const MODE_SITEVERIFY = 'siteverify';
    public const MODE_CHALLENGE = 'challenge';
    public const DEFAULT_TURNSTILE_ENDPOINT = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

    /** @var string */
    private $endpoint;

    /** @var string */
    private $secret;

    /** @var ?string */
    private $sitekey;

    /** @var int */
    private $timeoutMs;

    /** @var bool */
    private $failOpen;

    /** @var string */
    private $mode;

    /** @var ?callable */
    private $httpTransport;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(string $endpoint, string $secret, array $options = [])
    {
        $this->endpoint = rtrim(trim($endpoint), '/');
        $this->secret = trim($secret);
        $this->sitekey = isset($options['sitekey']) && $options['sitekey'] !== ''
            ? (string) $options['sitekey']
            : null;
        $timeoutMs = isset($options['timeoutMs']) ? (int) $options['timeoutMs'] : 5000;
        $this->timeoutMs = $timeoutMs > 0 ? $timeoutMs : 5000;
        $this->failOpen = isset($options['failOpen']) ? (bool) $options['failOpen'] : false;
        $mode = isset($options['mode']) ? (string) $options['mode'] : $this->inferMode($this->endpoint);
        $this->mode = $mode === self::MODE_CHALLENGE ? self::MODE_CHALLENGE : self::MODE_SITEVERIFY;
        $this->httpTransport = isset($options['httpTransport']) && is_callable($options['httpTransport'])
            ? $options['httpTransport']
            : null;
    }

    /**
     * Prevent accidental secret leakage via var_dump or print_r.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'endpoint' => $this->endpoint,
            'secret' => '[REDACTED]',
            'sitekey' => $this->sitekey,
            'timeoutMs' => $this->timeoutMs,
            'failOpen' => $this->failOpen,
            'mode' => $this->mode,
        ];
    }

    /**
     * Verify a captcha token against WordYeah /v1/siteverify or /v1/public/challenge/verify.
     *
     * @param array<string, mixed> $overrides
     */
    public function verify(string $token, ?string $remoteIp = null, array $overrides = []): VerifyResult
    {
        $trimmedToken = trim($token);
        if ($trimmedToken === '') {
            return new VerifyResult(false, false, ['missing-input-response'], null, null, $this->sitekey, null, null, null, 'missing-token');
        }
        if ($this->secret === '') {
            return new VerifyResult(false, false, ['missing-input-secret'], null, null, $this->sitekey, null, null, null, 'missing-secret');
        }

        $failOpen = array_key_exists('failOpen', $overrides) ? (bool) $overrides['failOpen'] : $this->failOpen;
        $timeoutMs = isset($overrides['timeoutMs']) && (int) $overrides['timeoutMs'] > 0
            ? (int) $overrides['timeoutMs']
            : $this->timeoutMs;
        $mode = isset($overrides['mode']) ? (string) $overrides['mode'] : $this->mode;
        $sitekey = array_key_exists('sitekey', $overrides)
            ? ($overrides['sitekey'] !== null && $overrides['sitekey'] !== '' ? (string) $overrides['sitekey'] : null)
            : $this->sitekey;

        $url = $this->resolveUrl($mode);
        if ($mode === self::MODE_CHALLENGE) {
            $payload = [
                'secret' => $this->secret,
                'token' => $trimmedToken,
                'response' => $trimmedToken,
            ];
            if ($sitekey !== null) {
                $payload['sitekey'] = $sitekey;
            }
            if ($remoteIp !== null && trim($remoteIp) !== '') {
                $payload['remoteip'] = trim($remoteIp);
            }
            $body = json_encode($payload);
            if ($body === false) {
                return new VerifyResult(false, false, ['encode-error'], null, null, $sitekey, null, null, null, 'encode-error');
            }
            $contentType = 'application/json';
        } else {
            $fields = [
                'secret' => $this->secret,
                'response' => $trimmedToken,
            ];
            if ($sitekey !== null) {
                $fields['sitekey'] = $sitekey;
            }
            if ($remoteIp !== null && trim($remoteIp) !== '') {
                $fields['remoteip'] = trim($remoteIp);
            }
            $body = http_build_query($fields, '', '&', PHP_QUERY_RFC3986);
            $contentType = 'application/x-www-form-urlencoded';
        }

        $response = $this->post($url, $body, $contentType, $timeoutMs);
        if ($response['transportError'] !== null) {
            $code = $response['timedOut'] ? 'timeout' : 'network-error';
            return $this->handleTransientFailure($failOpen, $code, $sitekey);
        }

        $statusCode = (int) $response['statusCode'];
        if ($statusCode >= 500 || $statusCode === 0) {
            return $this->handleTransientFailure($failOpen, 'http-5xx', $sitekey);
        }

        $decoded = json_decode((string) $response['body'], true);
        if (!is_array($decoded)) {
            if ($statusCode >= 400 && $statusCode < 500) {
                return new VerifyResult(false, false, ['http-' . $statusCode], null, null, $sitekey, null, null, null, 'http-4xx');
            }
            return $this->handleTransientFailure($failOpen, 'invalid-response', $sitekey);
        }

        return $this->parseResponse($decoded, $statusCode, $sitekey);
    }

    /**
     * Dual-mode helper accepting either a WordYeah token or a Cloudflare Turnstile token.
     *
     * @param array<string, mixed> $turnstileConfig
     */
    public function verifyTurnstileOrWordYeah(
        string $token,
        ?string $remoteIp = null,
        array $turnstileConfig = []
    ): VerifyResult {
        $trimmed = trim($token);
        if ($trimmed === '') {
            return new VerifyResult(false, false, ['missing-input-response'], null, null, $this->sitekey, null, null, null, 'missing-token');
        }

        $providerHint = isset($turnstileConfig['provider']) ? (string) $turnstileConfig['provider'] : 'auto';
        $turnstileSecret = isset($turnstileConfig['secret']) ? trim((string) $turnstileConfig['secret']) : '';

        $useTurnstile = false;
        if ($providerHint === 'turnstile') {
            $useTurnstile = true;
        } elseif ($providerHint === 'auto' && $turnstileSecret !== '' && !self::looksLikeWordYeahToken($trimmed)) {
            $useTurnstile = true;
        }

        if ($useTurnstile) {
            $endpoint = isset($turnstileConfig['endpoint']) && trim((string) $turnstileConfig['endpoint']) !== ''
                ? (string) $turnstileConfig['endpoint']
                : self::DEFAULT_TURNSTILE_ENDPOINT;
            $tsOptions = [
                'timeoutMs' => isset($turnstileConfig['timeoutMs']) ? (int) $turnstileConfig['timeoutMs'] : $this->timeoutMs,
                'failOpen' => array_key_exists('failOpen', $turnstileConfig) ? (bool) $turnstileConfig['failOpen'] : $this->failOpen,
                'mode' => self::MODE_SITEVERIFY,
            ];
            if ($this->httpTransport !== null) {
                $tsOptions['httpTransport'] = $this->httpTransport;
            }
            if (isset($turnstileConfig['httpTransport']) && is_callable($turnstileConfig['httpTransport'])) {
                $tsOptions['httpTransport'] = $turnstileConfig['httpTransport'];
            }
            $tsVerifier = new self($endpoint, $turnstileSecret, $tsOptions);
            $res = $tsVerifier->verify($trimmed, $remoteIp);
            if ($res->provider === null) {
                return new VerifyResult(
                    $res->success,
                    $res->degraded,
                    $res->errorCodes,
                    $res->challengeTs,
                    $res->hostname,
                    $res->sitekey,
                    $res->score,
                    $res->difficulty,
                    'turnstile',
                    $res->reason
                );
            }
            return $res;
        }

        return $this->verify($trimmed, $remoteIp);
    }

    /**
     * L1 silent signal helper for honeypot field and minimum form dwell time.
     *
     * @return array{ok: bool, reason: string}
     */
    public static function checkHoneypotAndTiming(
        ?string $honeypotValue,
        int $renderedAtUnixMs,
        int $minElapsedMs = 800,
        ?int $nowUnixMs = null
    ): array {
        if ($honeypotValue !== null && trim($honeypotValue) !== '') {
            return ['ok' => false, 'reason' => 'honeypot-filled'];
        }
        if ($renderedAtUnixMs <= 0) {
            return ['ok' => false, 'reason' => 'invalid-timestamp'];
        }
        $now = $nowUnixMs !== null ? $nowUnixMs : (int) floor(microtime(true) * 1000);
        $elapsed = $now - $renderedAtUnixMs;
        if ($elapsed < 0) {
            return ['ok' => false, 'reason' => 'clock-skew'];
        }
        if ($elapsed < $minElapsedMs) {
            return ['ok' => false, 'reason' => 'submitted-too-fast'];
        }
        return ['ok' => true, 'reason' => 'ok'];
    }

    public static function looksLikeWordYeahToken(string $token): bool
    {
        $trimmed = trim($token);
        if ($trimmed === '') {
            return false;
        }
        if (strpos($trimmed, 'wy_') === 0) {
            return true;
        }
        if ($trimmed[0] === '{') {
            $json = json_decode($trimmed, true);
            return is_array($json) && (isset($json['signature']) || isset($json['challenge']) || isset($json['algorithm']));
        }
        $normalized = strtr($trimmed, '-_', '+/');
        $pad = strlen($normalized) % 4;
        if ($pad > 0) {
            $normalized .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode($normalized, true);
        if ($decoded === false || $decoded === '' || $decoded[0] !== '{') {
            return false;
        }
        $json = json_decode($decoded, true);
        return is_array($json) && (isset($json['signature']) || isset($json['challenge']) || isset($json['algorithm']));
    }

    private function inferMode(string $endpoint): string
    {
        if (strpos($endpoint, '/v1/public/challenge/verify') !== false) {
            return self::MODE_CHALLENGE;
        }
        return self::MODE_SITEVERIFY;
    }

    private function resolveUrl(string $mode): string
    {
        if (
            substr($this->endpoint, -11) === '/siteverify'
            || strpos($this->endpoint, '/v1/public/challenge/verify') !== false
        ) {
            return $this->endpoint;
        }
        if ($mode === self::MODE_CHALLENGE) {
            return $this->endpoint . '/v1/public/challenge/verify';
        }
        return $this->endpoint . '/v1/siteverify';
    }

    private function handleTransientFailure(bool $failOpen, string $code, ?string $sitekey): VerifyResult
    {
        if ($failOpen) {
            return new VerifyResult(true, true, [$code], null, null, $sitekey, null, null, null, 'degraded-fail-open');
        }
        return new VerifyResult(false, false, [$code], null, null, $sitekey, null, null, null, 'failed-closed');
    }

    /**
     * @param array<string, mixed> $decoded
     */
    private function parseResponse(array $decoded, int $statusCode, ?string $fallbackSitekey): VerifyResult
    {
        $success = false;
        if (array_key_exists('success', $decoded)) {
            $success = (bool) $decoded['success'];
        } elseif (array_key_exists('verified', $decoded)) {
            $success = (bool) $decoded['verified'];
        } elseif (array_key_exists('ok', $decoded)) {
            $success = (bool) $decoded['ok'];
        }

        if ($statusCode >= 400) {
            $success = false;
        }

        $rawErrors = [];
        if (isset($decoded['error-codes']) && is_array($decoded['error-codes'])) {
            $rawErrors = $decoded['error-codes'];
        } elseif (isset($decoded['error_codes']) && is_array($decoded['error_codes'])) {
            $rawErrors = $decoded['error_codes'];
        } elseif (isset($decoded['errorCodes']) && is_array($decoded['errorCodes'])) {
            $rawErrors = $decoded['errorCodes'];
        }

        $errorCodes = [];
        foreach ($rawErrors as $item) {
            if (is_string($item) && $item !== '') {
                $errorCodes[] = $this->redact($item);
            }
        }
        if (!$success && count($errorCodes) === 0) {
            $errorCodes[] = $statusCode >= 400 ? ('http-' . $statusCode) : 'verification-failed';
        }

        $challengeTs = isset($decoded['challenge_ts']) && is_string($decoded['challenge_ts'])
            ? $decoded['challenge_ts']
            : (isset($decoded['challengeTs']) && is_string($decoded['challengeTs']) ? $decoded['challengeTs'] : null);
        $hostname = isset($decoded['hostname']) && is_string($decoded['hostname']) ? $decoded['hostname'] : null;
        $sitekey = isset($decoded['sitekey']) && is_string($decoded['sitekey']) ? $decoded['sitekey'] : $fallbackSitekey;
        $score = isset($decoded['score']) && is_numeric($decoded['score']) ? (float) $decoded['score'] : null;
        $difficulty = isset($decoded['difficulty']) && is_numeric($decoded['difficulty']) ? (int) $decoded['difficulty'] : null;
        $provider = isset($decoded['provider']) && is_string($decoded['provider']) ? $decoded['provider'] : null;
        $reason = isset($decoded['reason']) && is_string($decoded['reason']) ? $this->redact($decoded['reason']) : null;
        $degraded = isset($decoded['degraded']) ? (bool) $decoded['degraded'] : false;

        return new VerifyResult(
            $success,
            $degraded,
            $errorCodes,
            $challengeTs,
            $hostname,
            $sitekey,
            $score,
            $difficulty,
            $provider,
            $reason
        );
    }

    private function redact(string $text): string
    {
        if ($this->secret !== '' && strpos($text, $this->secret) !== false) {
            return str_replace($this->secret, '[REDACTED]', $text);
        }
        return $text;
    }

    /**
     * @return array{statusCode: int, body: string, transportError: ?string, timedOut: bool}
     */
    private function post(string $url, string $body, string $contentType, int $timeoutMs): array
    {
        if ($this->httpTransport !== null) {
            return ($this->httpTransport)($url, $body, $contentType, $timeoutMs);
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            if ($ch === false) {
                return ['statusCode' => 0, 'body' => '', 'transportError' => 'curl-init-failed', 'timedOut' => false];
            }
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_HTTPHEADER, [
                'Content-Type: ' . $contentType,
                'Accept: application/json',
            ]);
            curl_setopt($ch, CURLOPT_TIMEOUT_MS, $timeoutMs);
            curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, min($timeoutMs, 3000));

            $respBody = curl_exec($ch);
            $errno = curl_errno($ch);
            $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($respBody === false || $errno !== 0) {
                $timedOut = ($errno === 28); // CURLE_OPERATION_TIMEDOUT
                return [
                    'statusCode' => $statusCode,
                    'body' => '',
                    'transportError' => $timedOut ? 'timeout' : 'network-error',
                    'timedOut' => $timedOut,
                ];
            }
            return [
                'statusCode' => $statusCode,
                'body' => (string) $respBody,
                'transportError' => null,
                'timedOut' => false,
            ];
        }

        $timeoutSec = max(0.05, $timeoutMs / 1000.0);
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: {$contentType}\r\nAccept: application/json\r\n",
                'content' => $body,
                'timeout' => $timeoutSec,
                'ignore_errors' => true,
            ],
        ]);

        $respBody = @file_get_contents($url, false, $context);
        $statusCode = 0;
        if (isset($http_response_header) && is_array($http_response_header) && isset($http_response_header[0])) {
            if (preg_match('/HTTP\/\S+\s+(\d{3})/', $http_response_header[0], $m) === 1) {
                $statusCode = (int) $m[1];
            }
        }
        if ($respBody === false) {
            return ['statusCode' => 0, 'body' => '', 'transportError' => 'network-error', 'timedOut' => true];
        }
        return [
            'statusCode' => $statusCode,
            'body' => (string) $respBody,
            'transportError' => null,
            'timedOut' => false,
        ];
    }
}
