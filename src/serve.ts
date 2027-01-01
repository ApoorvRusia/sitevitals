// serve — web UI entrypoint: `node dist/serve.js [--port 8787]
// [--host 127.0.0.1] [--allow-private]`. Separate from cli.ts so the CLI
// contract (exit codes, --json) is untouched by the web slice.
import { runAllChecks } from './orchestrator.js';
import { scoreResults } from './scorer.js';
import { renderReport } from './report.js';
import { startWebUi } from './webui.js';

const VERSION = '1.0.0';

function flagValue(args: string[], flag: string): string | undefined {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined;
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log('Usage: node dist/serve.js [--port 8787] [--host 127.0.0.1] [--allow-private]');
  process.exit(0);
}
const portRaw = Number(flagValue(args, '--port') ?? 8787);
const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw < 65536 ? portRaw : 8787;

startWebUi(
  { scan: runAllChecks, score: scoreResults, renderReport, version: VERSION },
  { port, host: flagValue(args, '--host') ?? '127.0.0.1', allowPrivate: args.includes('--allow-private') },
);
