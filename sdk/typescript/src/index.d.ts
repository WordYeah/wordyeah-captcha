export type VerifyMode = 'siteverify' | 'challenge';

export interface VerifierOptions {
  endpoint: string;
  secret: string;
  sitekey?: string | null;
  timeoutMs?: number;
  failOpen?: boolean;
  mode?: VerifyMode;
  fetch?: typeof globalThis.fetch;
}

export interface VerifyOverrides {
  sitekey?: string | null;
  timeoutMs?: number;
  failOpen?: boolean;
  mode?: VerifyMode;
}

export interface TurnstileFallbackOptions {
  provider?: 'auto' | 'wordyeah' | 'turnstile';
  endpoint?: string;
  secret?: string;
  timeoutMs?: number;
  failOpen?: boolean;
  fetch?: typeof globalThis.fetch;
}

export interface VerifyResult {
  success: boolean;
  degraded: boolean;
  errorCodes: string[];
  challengeTs: string | null;
  hostname: string | null;
  sitekey: string | null;
  score: number | null;
  difficulty: number | null;
  provider: string | null;
  reason: string | null;
}

export interface L1CheckResult {
  ok: boolean;
  reason: 'ok' | 'honeypot-filled' | 'invalid-timestamp' | 'clock-skew' | 'submitted-too-fast';
}

export const DEFAULT_TURNSTILE_ENDPOINT: string;

export function looksLikeWordYeahToken(token: string): boolean;

export function checkHoneypotAndTiming(
  honeypotValue: string | null | undefined,
  renderedAtUnixMs: number,
  minElapsedMs?: number,
  nowUnixMs?: number,
): L1CheckResult;

export class WordYeahVerifier {
  readonly endpoint: string;
  readonly sitekey: string | null;
  readonly timeoutMs: number;
  readonly failOpen: boolean;
  readonly mode: VerifyMode;

  constructor(options: VerifierOptions);

  toJSON(): {
    endpoint: string;
    sitekey: string | null;
    timeoutMs: number;
    failOpen: boolean;
    mode: VerifyMode;
  };

  verify(
    token: string,
    remoteIp?: string | null,
    overrides?: VerifyOverrides,
  ): Promise<VerifyResult>;

  verifyTurnstileOrWordYeah(
    token: string,
    remoteIp?: string | null,
    turnstileConfig?: TurnstileFallbackOptions,
  ): Promise<VerifyResult>;
}

export function createVerifier(options: VerifierOptions): WordYeahVerifier;
