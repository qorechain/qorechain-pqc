// Derives vectors/key-structure-v2.flat.txt from vectors/key-structure-v2.json
// (verdicts computed by the chain's own key structure functions), for the C
// test, which reads line-based vectors.
//
// Line format (space-separated, "-" = no value):
//   keystruct <algorithm> <weak 0|1> <probeVerifies 0|1|-> <probeSha256Hex|-> <publicKeyHex> <name...>
// The name is the rest of the line after the public key.
//
// Run: node scripts/gen-key-structure-flat.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const vdir = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const kv = JSON.parse(readFileSync(join(vdir, 'key-structure-v2.json'), 'utf8'));
const lines = ['# derived from key-structure-v2.json by scripts/gen-key-structure-flat.mjs'];
for (const v of kv.vectors) {
  const probe = v.ProbeSignatureVerifies === undefined ? '-' : v.ProbeSignatureVerifies ? '1' : '0';
  lines.push(['keystruct', v.Algorithm, v.WeakV2 ? '1' : '0', probe, v.ProbeSignatureSha256 || '-',
    v.PublicKey, v.Name].join(' '));
}
writeFileSync(join(vdir, 'key-structure-v2.flat.txt'), lines.join('\n') + '\n');
console.log(`wrote ${kv.vectors.length} keystruct vectors`);
