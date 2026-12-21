// Look one content hash up in a sharded content view.
// Usage: node lookup_content.mjs DATA_DIR CONTENT_HASH
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

const DOMAIN = "lbry-content/shards/1\n";
const BITS = 14;

function slotFor(key) {
  const digest = createHash("sha256").update(DOMAIN + key, "utf8").digest();
  return digest.readUInt16BE(0) & ((1 << BITS) - 1);
}

const [dataDir, key] = process.argv.slice(2);
if (!dataDir || !key) {
  console.error("usage: node lookup_content.mjs DATA_DIR CONTENT_HASH");
  process.exit(2);
}

const manifestPath = path.join(dataDir, "trie", "content-shards-manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
console.log(
  `manifest format=${manifest.format} bound=(${manifest.height} ${manifest.trie_height} ${manifest.tip_hash})`,
);

const slot = slotFor(key);
const width = String(1 << BITS).length;
const slotPath = path.join(dataDir, "trie", "content-shards", `${String(slot).padStart(width, "0")}.jsonl`);
console.log(`slot=${slot} file=${slotPath}`);

if (!existsSync(slotPath)) {
  console.log("no rows carry this hash");
  process.exit(0);
}

const raw = readFileSync(slotPath);
const split = raw.indexOf(0x0a);
const header = JSON.parse(raw.subarray(0, split).toString("utf8"));
const body = raw.subarray(split + 1);
const got = createHash("sha256").update(body).digest("hex");
if (got !== header.sha256) {
  console.error(`slot body checksum mismatch: want ${header.sha256} got ${got}`);
  process.exit(1);
}
console.log(`verified rows=${header.count}`);

for (const line of body.toString("utf8").split("\n")) {
  if (!line) continue;
  const row = JSON.parse(line);
  if (row.hash === key) console.log(JSON.stringify(row));
}