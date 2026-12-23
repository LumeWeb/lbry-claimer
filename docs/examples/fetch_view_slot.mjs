// Fetch one token's rows from a published mirror over HTTP.
// Usage: node fetch_view_slot.mjs MIRROR_BASE_URL TOKEN
import { createHash } from "node:crypto";

const DOMAIN = "lbry-token/shards/1\n";
const BITS = 16;

function slotFor(key) {
  const digest = createHash("sha256").update(DOMAIN + key, "utf8").digest();
  return digest.readUInt16BE(0) & ((1 << BITS) - 1);
}

const [baseUrl, key] = process.argv.slice(2);
if (!baseUrl || !key) {
  console.error("usage: node fetch_view_slot.mjs MIRROR_BASE_URL TOKEN");
  process.exit(2);
}

const base = baseUrl.replace(/\/+$/, "");

async function get(url) {
  const resp = await fetch(url);
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`GET ${url}: ${resp.status}`);
  return Buffer.from(await resp.arrayBuffer());
}

const manifest = await get(`${base}/trie/token-shards-manifest.json`);
if (manifest === null) {
  console.error(`no manifest at ${base}/trie/token-shards-manifest.json`);
  process.exit(1);
}

const slot = slotFor(key);
const width = String(1 << BITS).length;
const body = await get(`${base}/trie/token-shards/${String(slot).padStart(width, "0")}.jsonl`);
if (body === null) {
  console.error("no rows carry this token");
  process.exit(1);
}

const split = body.indexOf(0x0a);
const header = JSON.parse(body.subarray(0, split).toString("utf8"));
const rest = body.subarray(split + 1);
const got = createHash("sha256").update(rest).digest("hex");
if (got !== header.sha256) {
  console.error(`slot body checksum mismatch: want ${header.sha256} got ${got}`);
  process.exit(1);
}

console.log(`verified rows=${header.count}`);
for (const line of rest.toString("utf8").split("\n")) {
  if (!line) continue;
  const row = JSON.parse(line);
  if (row.token === key) console.log(JSON.stringify(row));
}