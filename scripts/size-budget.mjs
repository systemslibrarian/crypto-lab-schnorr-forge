// Compressed-size budget for the shipped bundle. Keeps the lab's performance
// advantage from silently eroding. Run after `npm run build`.
//
// The 35/10 kB limits govern what the first paint loads: the index entry and
// its CSS, exactly as before the Python Challenge existed. The Challenge loads
// later in its own chunks (the panel and its stylesheet when its tab first
// opens, then Python's loader on the first Run), so each of those has its own
// cap here instead of disappearing from the check.
import { readdirSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';

const BUDGETS = {
  'initial JS': 35 * 1024,
  'initial CSS': 10 * 1024,
  'deferred Challenge JS': 30 * 1024,
  'deferred Challenge CSS': 5 * 1024,
  'deferred Python loader JS': 10 * 1024,
}; // gzip bytes
const assetsDir = join('dist', 'assets');

let files;
try {
  files = readdirSync(assetsDir);
} catch {
  console.error('No dist/assets — run `npm run build` first.');
  process.exit(1);
}

const bucketOf = (f) =>
  /^index-.*\.js$/.test(f) ? 'initial JS'
    : /^index-.*\.css$/.test(f) ? 'initial CSS'
      : /^student-challenge-.*\.js$/.test(f) ? 'deferred Challenge JS'
        : /^student-challenge-.*\.css$/.test(f) ? 'deferred Challenge CSS'
          : /^runtime-.*\.js$/.test(f) ? 'deferred Python loader JS'
            : null;

const totals = Object.fromEntries(Object.keys(BUDGETS).map((bucket) => [bucket, 0]));
const seen = Object.fromEntries(Object.keys(BUDGETS).map((bucket) => [bucket, 0]));
let failed = false;
for (const f of files) {
  if (!f.endsWith('.js') && !f.endsWith('.css')) continue;
  const gz = gzipSync(readFileSync(join(assetsDir, f))).length;
  const bucket = bucketOf(f);
  console.log(`  ${f}: ${(gz / 1024).toFixed(2)} kB gzip`);
  if (!bucket) {
    // A chunk no budget names would escape the check, so it fails instead.
    console.log(`FAIL ${f} belongs to no budget`);
    failed = true;
    continue;
  }
  totals[bucket] += gz;
  seen[bucket] += 1;
}

for (const [bucket, used] of Object.entries(totals)) {
  const budget = BUDGETS[bucket];
  const ok = seen[bucket] === 1 && used <= budget;
  failed ||= !ok;
  console.log(
    `${ok ? 'OK  ' : 'FAIL'} ${bucket}: ${(used / 1024).toFixed(2)} kB / ${(budget / 1024).toFixed(0)} kB gzip budget (${seen[bucket]} file${seen[bucket] === 1 ? '' : 's'})`,
  );
}
process.exit(failed ? 1 : 0);
