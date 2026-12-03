<?php

declare(strict_types=1);

namespace WordYeah\Captcha;

final class VerifyResult
{
    /** @var bool */
    public $success;

    /** @var bool */
    public $degraded;

    /** @var string[] */
    public $errorCodes;

    /** @var ?string */
    public $challengeTs;

    /** @var ?string */
    public $hostname;

    /** @var ?string */
    public $sitekey;

    /** @var ?float */
    public $score;

    /** @var ?int */
    public $difficulty;

    /** @var ?string */
    public $provider;

    /** @var ?string */
    public $reason;

    /**
     * @param string[] $errorCodes
     */
    public function __construct(
        bool $success,
        bool $degraded = false,
        array $errorCodes = [],
        ?string $challengeTs = null,
        ?string $hostname = null,
        ?string $sitekey = null,
        ?float $score = null,
        ?int $difficulty = null,
        ?string $provider = null,
        ?string $reason = null
    ) {
        $this->success = $success;
        $this->degraded = $degraded;
        $this->errorCodes = array_values($errorCodes);
        $this->challengeTs = $challengeTs;
        $this->hostname = $hostname;
        $this->sitekey = $sitekey;
        $this->score = $score;
        $this->difficulty = $difficulty;
        $this->provider = $provider;
        $this->reason = $reason;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'success' => $this->success,
            'degraded' => $this->degraded,
            'errorCodes' => $this->errorCodes,
            'challengeTs' => $this->challengeTs,
            'hostname' => $this->hostname,
            'sitekey' => $this->sitekey,
            'score' => $this->score,
            'difficulty' => $this->difficulty,
            'provider' => $this->provider,
            'reason' => $this->reason,
        ];
    }
}
