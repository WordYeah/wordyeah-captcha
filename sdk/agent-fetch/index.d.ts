import type { KeyObject } from "node:crypto";

export declare const HEADER_AGENT_PASS: "X-WordYeah-Agent-Pass";
export declare const HEADER_CAPTCHA_TOKEN: "X-WordYeah-Captcha-Token";
export declare const PROBLEM_TYPE_POW_REQUIRED: "https://wuyan.org/probs/pow-required";

export interface WordYeahPowV2Challenge {
  algorithm?: string;
  provider?: "wordyeah-pow-v2" | string;
  version?: 2 | number;
  salt: string;
  count?: number;
  submax?: number;
  challenges: string[];
  signature: string;
}

export interface WordYeahAltchaChallenge {
  algorithm?: string;
  provider?: "altcha-sha256-v1" | "altcha" | string;
  challenge: string;
  maxnumber?: number;
  salt: string;
  signature: string;
}

export interface WordYeahIssueEnvelope {
  challenge_id?: string;
  provider?: "wordyeah-pow-v2" | "altcha-sha256-v1" | string;
  action?: string;
  expires_at?: number;
  challenge: WordYeahPowV2Challenge | WordYeahAltchaChallenge;
}

export interface WordYeahPowV2SolvedPayload {
  algorithm: string;
  provider: "wordyeah-pow-v2";
  version: 2;
  salt: string;
  count: number;
  submax: number;
  challenges: string[];
  solutions: number[];
  signature: string;
  solve_ms: number;
}

export interface WordYeahAltchaSolvedPayload {
  algorithm: string;
  challenge: string;
  number: number;
  salt: string;
  signature: string;
  took: number;
  solve_ms: number;
}

export interface SolveWordYeahPoWResult {
  token: string;
  provider: "wordyeah-pow-v2" | "altcha-sha256-v1";
  solveMs: number;
  payload: WordYeahPowV2SolvedPayload | WordYeahAltchaSolvedPayload;
}

export interface SignRFC9421RequestInput {
  method?: string;
  url: string | URL;
  keyId: string;
  privateKeyPem: string | Buffer | KeyObject;
  signatureAgent?: string;
  created?: number | Date;
  expires?: number | Date;
}

export interface RFC9421SignedHeaders {
  "Signature-Input": string;
  Signature: string;
  "Signature-Agent"?: string;
  readonly headers: Record<string, string>;
  readonly signatureInput: string;
  readonly signature: string;
  readonly signatureBase: string;
  readonly created: number;
}

export interface RFC9421AgentConfig {
  keyId: string;
  privateKeyPem: string | Buffer | KeyObject;
  signatureAgent?: string;
}

export interface CreateAgentFetchOptions {
  agentPassport?: string | (() => string | Promise<string>);
  rfc9421?: RFC9421AgentConfig;
  sitekey?: string;
  provider?: "wordyeah-pow-v2" | "altcha-sha256-v1" | string;
  action?: string;
  issueUrl?: string;
  autoSolvePoW?: boolean;
  fetch?: typeof globalThis.fetch;
}

export declare function solveWordYeahPoW(
  issueResp: WordYeahIssueEnvelope | WordYeahPowV2Challenge | WordYeahAltchaChallenge
): SolveWordYeahPoWResult;

export declare function signRFC9421Request(
  input: SignRFC9421RequestInput
): RFC9421SignedHeaders;

export declare function createAgentFetch(
  options?: CreateAgentFetchOptions
): (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
