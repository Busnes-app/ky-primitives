// Runs ky-ui's own keyring.js against Go. argv[2] is the module to test. stdin is
// {subkey, plaintext, contexts, sealed}: Go's envelopes, one per context (hex). stdout is one
// {plaintext, envelope, refused} per context: what keyring.js opened, its own envelope of the
// same plaintext, and how many one-byte changes of Go's envelope it refused.
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';

const { sealEnvelope, openEnvelope } = await import(pathToFileURL(process.argv[2]));
const hex = b => Buffer.from(b).toString('hex');
const bytes = h => new Uint8Array(Buffer.from(h, 'hex'));
const job = JSON.parse(readFileSync(0, 'utf8'));
const kek = await crypto.subtle.importKey('raw', bytes(job.subkey), 'HKDF', false, ['deriveKey', 'deriveBits']);
const out = [];
for (const [i, ctx] of job.contexts.entries()) {
  const sealed = bytes(job.sealed[i]);
  let refused = 0;
  for (let at = 0; at < sealed.length; at += 1) {
    const bad = sealed.slice();
    bad[at] ^= 1;
    await openEnvelope(kek, ctx, bad).catch(err => {
      if (err.code !== 'decrypt_failed') throw err;
      refused += 1;
    });
  }
  out.push({ plaintext: hex(await openEnvelope(kek, ctx, sealed)), envelope: hex(await sealEnvelope(kek, ctx, bytes(job.plaintext))), refused });
}
process.stdout.write(JSON.stringify(out));
