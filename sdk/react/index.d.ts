import type { CSSProperties, ForwardRefExoticComponent, RefAttributes, RefObject } from 'react';

export type WordYeahMode = 'checkbox' | 'auto' | 'invisible';
export type WordYeahTheme = 'auto' | 'light' | 'dark';
export type WordYeahState = 'idle' | 'verified' | 'degraded' | 'error';

export interface WordYeahDegradedDetail {
  id: string;
  sitekey: string;
  reason: string;
  degraded: true;
}

export interface WordYeahErrorDetail {
  id?: string;
  error: string;
  message?: string;
}

export interface WordYeahCaptchaHandle {
  reset(): void;
}

export interface WordYeahCaptchaProps {
  sitekey: string;
  endpoint?: string;
  fallbackEndpoint?: string;
  scriptUrl?: string;
  fallbackScriptUrl?: string;
  timeoutMs?: number;
  mode?: WordYeahMode;
  theme?: WordYeahTheme;
  whitelabel?: boolean;
  failClosed?: boolean;
  lang?: string;
  inputName?: string;
  brand?: string;
  nonce?: string;
  provider?: string;
  degradeEndpoint?: string;
  className?: string;
  style?: CSSProperties;
  id?: string;
  onVerify?: (token: string) => void;
  onDegraded?: (detail: WordYeahDegradedDetail | null) => void;
  onError?: (err: WordYeahErrorDetail) => void;
}

export interface LoadWordYeahScriptOptions {
  nonce?: string;
}

export interface UseWordYeahCaptchaOptions {
  onVerify?: (token: string) => void;
  onDegraded?: (detail: WordYeahDegradedDetail | null) => void;
  onError?: (err: WordYeahErrorDetail) => void;
}

export interface UseWordYeahCaptchaResult {
  ref: RefObject<WordYeahCaptchaHandle | null>;
  token: string;
  state: WordYeahState;
  degradedReason: string | null;
  error: WordYeahErrorDetail | null;
  reset: () => void;
  onVerify: (token: string) => void;
  onDegraded: (detail: WordYeahDegradedDetail | null) => void;
  onError: (err: WordYeahErrorDetail) => void;
  bind: {
    ref: RefObject<WordYeahCaptchaHandle | null>;
    onVerify: (token: string) => void;
    onDegraded: (detail: WordYeahDegradedDetail | null) => void;
    onError: (err: WordYeahErrorDetail) => void;
  };
}

export const DEFAULT_ENDPOINT: string;
export const DEFAULT_FALLBACK_ENDPOINT: string;
export const DEFAULT_SCRIPT_URL: string;
export const DEFAULT_FALLBACK_SCRIPT_URL: string;
export const DEFAULT_TIMEOUT_MS: number;

export function loadWordYeahScript(
  primaryUrl?: string,
  fallbackUrl?: string,
  options?: LoadWordYeahScriptOptions,
): Promise<unknown>;

export const WordYeahCaptcha: ForwardRefExoticComponent<
  WordYeahCaptchaProps & RefAttributes<WordYeahCaptchaHandle>
>;

export function useWordYeahCaptcha(
  options?: UseWordYeahCaptchaOptions,
): UseWordYeahCaptchaResult;

export default WordYeahCaptcha;
