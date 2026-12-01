// repo orchestrator — collects the working tree, then runs the registered
// repo check modules over it and assembles RepoScanOutput. Report-only:
// nothing here writes to the scanned repo, and no check ever leaves the
// machine except the OSV deps query (package names + versions only).
// Caps (max files / max file size) and the per-check timeouts are the
// emergency stop: a runaway scan is bounded, never unbounded.
import { RepoCheckModule, RepoFinding, RepoCheckContext, RepoScanOutput } from './types.js';
import { collectFiles, resolveRepoRoot } from './scanner.js';
import { loadAllowlist } from './allowlist.js';
import { secretsCheck } from './checks/secrets.js';
import { depsCheck } from './checks/deps.js';
import { injectionCheck } from './checks/injection.js';
import { redosCheck } from './checks/redos.js';
import { mathRandomCheck } from './checks/math-random.js';
import { timingUnsafeCheck } from './checks/timing-unsafe.js';
import { prototypePollutionCheck } from './checks/prototype-pollution.js';
import { jwtAlgCheck } from './checks/jwt-alg.js';
import { templateInjectionCheck } from './checks/template-injection.js';
import { xxeConfigCheck } from './checks/xxe-config.js';
import { trustProxyCheck } from './checks/trust-proxy.js';
import { unicodeIdentityCheck } from './checks/unicode-identity.js';
import { dockerfileCheck } from './checks/dockerfile.js';
import { licensesCheck } from './checks/licenses.js';
import { ciConfigCheck } from './checks/cichecks.js';

// Check modules register here, one per slice:
// PR2 secrets, PR3 deps (npm first), PR4 injection (JS/TS),
// check 08 extra secrets rules, check 09 Python deps, check 10 Go deps,
// check 11 Dockerfile, check 12 license audit, check 13 CI config.
// v2 batch (733–744): 743 ReDoS heuristic ('review', weight 0).
// 736 weak randomness in security contexts (fail, weight 10).
// 737 timing-unsafe secret comparison (fail, weight 8, medium).
// 738 prototype pollution sinks (fail, weight 12, high).
// 740 JWT algorithm confusion (fail, weight 12, high).
// 744 template injection sinks (fail, weight 10, high).
// 739 XXE parser configuration (fail, weight 10, high).
const MODULES: RepoCheckModule[] = [secretsCheck, depsCheck, injectionCheck, redosCheck, mathRandomCheck, timingUnsafeCheck, prototypePollutionCheck, jwtAlgCheck, templateInjectionCheck, xxeConfigCheck, trustProxyCheck, unicodeIdentityCheck, dockerfileCheck, licensesCheck, ciConfigCheck];

export interface RepoScanOptions {
  allowlistPath?: string;
  osvFixture?: string;
}

export async function runRepoScan(rawRoot: string, opts: RepoScanOptions = {}): Promise<RepoScanOutput> {
  const root = resolveRepoRoot(rawRoot);
  const { files, skippedFiles, hitFileCap } = collectFiles(root);
  const allowlist = loadAllowlist(root, opts.allowlistPath);
  const ctx: RepoCheckContext = { root, allowlist, osvFixture: opts.osvFixture };
  const results: RepoFinding[] = [];

  for (const mod of MODULES) {
    try {
      const findings = await mod.run(files, ctx);
      if (findings.length === 0) {
        results.push({
          id: `${mod.id}-clean`,
          name: mod.name,
          status: 'pass',
          severity: 'low',
          detail: mod.cleanDetail(files.length),
        });
      } else {
        results.push(...findings);
      }
    } catch (err) {
      // A crashed check is an error, never a vulnerability.
      results.push({
        id: mod.id,
        name: mod.name,
        status: 'error',
        severity: 'medium',
        detail: `${mod.name} could not run: ${(err as Error).message}`,
      });
    }
  }

  if (MODULES.length === 0) {
    results.push({
      id: 'repo-scaffold',
      name: 'Repo scan scaffold',
      status: 'pass',
      severity: 'low',
      detail: `Collected ${files.length} file(s) under caps; no check modules registered yet (they land one per slice: secrets, deps, injection).`,
    });
  }

  return {
    target: root,
    scannedAt: new Date().toISOString(),
    filesScanned: files.length,
    filesSkipped: skippedFiles,
    hitFileCap,
    results,
  };
}
