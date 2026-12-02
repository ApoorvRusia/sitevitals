// scorer — weights table → 0–100. Tune here, not in check logic.
// 'fail' subtracts its weight; 'error' subtracts nothing (unknown ≠ vulnerable).
import { CheckResult } from './types.js';

export const WEIGHTS: Record<string, number> = {
  'https-redirect': 7,
  hsts: 9,
  'hsts-preload': 2,
  csp: 9,
  framing: 6,
  nosniff: 4,
  'referrer-policy': 2,
  'version-leak': 4,
  'cookie-flags': 4,
  'permissions-policy': 2,
  'isolation-headers': 4,
  'security-txt': 2,
  'graphql-introspection': 6,
  'cache-reflection': 4,
  'http2-rapid-reset': 0, // review-only (734), never scored
  'tls-cert': 9,
  'tls-version': 6,
  'cert-expiry-window': 6,
  spf: 5,
  dmarc: 5,
  caa: 4,
};

export interface Score {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  passed: number;
  failed: number;
  errors: number;
  /** 'review' findings (743): shown separately, never scored. */
  reviewed: number;
}

export function scoreResults(results: CheckResult[], weights: Record<string, number> = WEIGHTS): Score {
  let score = 100;
  let passed = 0;
  let failed = 0;
  let errors = 0;
  let reviewed = 0;
  for (const r of results) {
    if (r.status === 'pass') passed++;
    else if (r.status === 'fail') {
      failed++;
      score -= weights[r.id] ?? 5;
    } else if (r.status === 'review') reviewed++;
    else errors++;
  }
  score = Math.max(0, Math.round(score));
  const grade: Score['grade'] = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  return { score, grade, passed, failed, errors, reviewed };
}
