# Reading the archive

This page is for a client that holds a copy of an archive and wants to answer one
question from it: which claim wins a name, what every record under a name is,
which claims declare a content hash, which claims carry a word or tag, what a
stored locator resolves to, what a channel published, or which names start with
a prefix. Each answer costs one small file, not the archive.

The producer side of the format lives in `README.md`: what a range holds, how the
roots commit to content, and what verification checks. This page covers the other
half: the derived views a reader queries, the placement algorithm behind them,
and working examples in ES6 JavaScript, Python, and bash.

## Where things live

Under `scan.data_dir`:

    <ranges>            directories named %08d-%08d, one per range
    index/              name.jsonl, claim_id.jsonl, tx.jsonl, manifest.json
    trie/               checkpoint.gob, claim_dbs/, and the derived views below

The derived views a reader queries sit beside `trie/checkpoint.gob`:

| view | whole file | slot directory | slot bits | placement domain | key field |
|---|---|---|---|---|---|
| winners | `winners.jsonl` | `winners-shards/` | 12 | `lbry-winners/shards/1\n` | `name` |
| entities | `entities.jsonl` | `entities-shards/` | 14 | `lbry-entities/shards/1\n` | `name` |
| content | none | `content-shards/` | 14 | `lbry-content/shards/1\n` | `hash` |
| token | none | `token-shards/` | 16 | `lbry-token/shards/1\n` | `token` |
| channel | none | `channel-shards/` | 14 | `lbry-channel/shards/1\n` | `channel` |
| uri | none | `uri-shards/` | 14 | `lbry-uri/shards/1\n` | `uri` |
| name directory | none | `name-shards/` chunks | none | none | whole name, lowercased order |

Each slot directory carries a manifest beside it named `<view>-shards-manifest.json`.
The name directory's manifest is `name-shards-manifest.json` beside `name-shards/`.

## How a slot is chosen

Two lines of production code decide it (`internal/trie/shardstore.go`):

```go
func shardSlot(domain, key string, bits int) int {
	h := sha256.Sum256([]byte(domain + key))
	return int(binary.BigEndian.Uint16(h[:]) & uint16(1<<uint(bits)-1))
}

func slotWidth(bits int) int { return len(strconv.Itoa(1 << bits)) }
```

The first two bytes of SHA-256 over the view's domain and the key, masked to the
bit count. Same input, same slot, every time; a reader never scans the others.
The width comes from `slotWidth`, not a per-view constant, so file names and the
manifest's `bits` cannot disagree: 12 bits name four-digit files, 14 and 16 name
five-digit ones.

A slot file describes itself. Line one is a header; the rows follow as JSON lines:

```json
{"count":1,"sha256":"4223e8533fb79de13ef93c5a69edc0288bd5dd1fcf8afd62ca0ebfe0905d4a8c"}
{"kind":"sdhash","hash":"355c1edf87e468575735b6691b832d8a6a18e2eb0c8437c684ad8ed8437c336209221402524b2a8e728c0f80d02a5393","name":"dpvanjq5rf4-odysee","claim_id":"54100d9ecf7eb52667115b08625f61e83503180b"}
```

The checksum covers the body bytes after that first newline, exactly as the writer
hashed them, so a reader verifies a slot from the file alone and never trusts rows
whose body does not hash to its header.

The manifest beside the slots binds the view to checkpoint state: `format`,
`height`, `trie_height`, `tip_hash`, plus `bits`, `count`, and `slots`. A manifest
whose format or layout disagrees with the writer's is unreadable.

## What a client can ask, and where the answer lives

| question | view and key | what comes back |
|---|---|---|
| which claim wins a name | winners, exact `name` | one winner row: name, claim id, tx id, vout, amount |
| every record under a name | entities, exact `name` | one entity row: claims grouped by claim id, each with its records in height order and a winner flag |
| which claims declare a content hash | content, the hash string as stored | pointer rows: kind, hash, name, claim id |
| which claims carry a word or tag | token, the lowercased trimmed key | pointer rows capped per token to its newest entries |
| what a channel published | channel, the channel claim id | pointer rows: channel, claim id, name, height |
| what a stored locator resolves to | uri, the exact url string | pointer rows: uri, name, claim id |
| which names start with a prefix | name directory, lowercased prefix | name pointer rows across the chunks the prefix spans |
| full event records by name, claim id, or tx | index views, sorted jsonl | event rows in each view's order |

The index views hold whole event rows: `name.jsonl` sorted by name then height
then tx id, `claim_id.jsonl` sorted by claim id then height then tx id, and
`tx.jsonl` sorted by tx id then output then height. Their manifest lists one entry
per view with its file, row count, and root.

## A worked lookup in three languages

The content view answers "which claims declare this hash". The recipe is the same
for every slot view: read the manifest, compute the slot, verify the body against
the header, then filter rows by key. Only the domain, the bit count, and the key
field change.

### bash

```bash
#!/usr/bin/env bash
set -euo pipefail
DATA_DIR=$1 KEY=$2
DOMAIN='lbry-content/shards/1
'
BITS=14
MASK=$(( (1 << BITS) - 1 ))
WIDTH=$(awk -v b="$BITS" 'BEGIN { print length(2^b) }')

MANIFEST="$DATA_DIR/trie/content-shards-manifest.json"
jq -r '"manifest format=\(.format) bound=(\(.height) \(.trie_height) \(.tip_hash))"' "$MANIFEST"

SLOT=$(( 0x$(printf '%s%s' "$DOMAIN" "$KEY" | sha256sum | cut -c1-4) & MASK ))
FILE=$(printf '%s/trie/content-shards/%0*d.jsonl' "$DATA_DIR" "$WIDTH" "$SLOT")
echo "slot=$SLOT file=$FILE"

WANT=$(head -n1 "$FILE" | jq -r .sha256)
GOT=$(tail -n +2 "$FILE" | sha256sum | cut -d' ' -f1)
[ "$GOT" = "$WANT" ] || { echo "checksum mismatch" >&2; exit 1; }
tail -n +2 "$FILE" | jq -c --arg k "$KEY" 'select(.hash == $k)'
```

### Python

```python
import hashlib, json, os, sys

DOMAIN = "lbry-content/shards/1\n"
BITS = 14

data_dir, key = sys.argv[1], sys.argv[2]
manifest = json.load(open(os.path.join(data_dir, "trie", "content-shards-manifest.json")))
print("manifest format=%s bound=(%s %s %s)" % (
    manifest["format"], manifest["height"], manifest["trie_height"], manifest["tip_hash"]))

digest = hashlib.sha256((DOMAIN + key).encode()).digest()
slot = int.from_bytes(digest[:2], "big") & ((1 << BITS) - 1)
width = len(str(1 << BITS))
path = os.path.join(data_dir, "trie", "content-shards", f"{slot:0{width}d}.jsonl")

raw = open(path, "rb").read()
head, _, body = raw.partition(b"\n")
header = json.loads(head)
if hashlib.sha256(body).hexdigest() != header["sha256"]:
    sys.exit("slot body checksum mismatch")
for line in body.splitlines():
    if line and json.loads(line)["hash"] == key:
        print(json.dumps(json.loads(line)))
```

### ES6 JavaScript

The runnable file lives at `docs/examples/lookup_content.mjs`; the listing below is
the whole program.

```js
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";

const DOMAIN = "lbry-content/shards/1\n";
const BITS = 14;

const [dataDir, key] = process.argv.slice(2);
const manifest = JSON.parse(readFileSync(path.join(dataDir, "trie", "content-shards-manifest.json"), "utf8"));
console.log(`manifest format=${manifest.format} bound=(${manifest.height} ${manifest.trie_height} ${manifest.tip_hash})`);

const digest = createHash("sha256").update(DOMAIN + key, "utf8").digest();
const slot = digest.readUInt16BE(0) & ((1 << BITS) - 1);
const width = String(1 << BITS).length;
const slotPath = path.join(dataDir, "trie", "content-shards", `${String(slot).padStart(width, "0")}.jsonl`);

const raw = readFileSync(slotPath);
const split = raw.indexOf(0x0a);
const header = JSON.parse(raw.subarray(0, split).toString("utf8"));
const body = raw.subarray(split + 1);
if (createHash("sha256").update(body).digest("hex") !== header.sha256) {
  console.error("slot body checksum mismatch");
  process.exit(1);
}
for (const line of body.toString("utf8").split("\n")) {
  if (!line) continue;
  const row = JSON.parse(line);
  if (row.hash === key) console.log(JSON.stringify(row));
}
```

All three run against the same fixture window and agree. The output below is what
they printed for one hash in slot zero:

```
manifest format=lbry-content-shards/1 bound=(2249726 300 4e68d7ea7c321b3efcebc4c8d163de4c80c285f43b579d6aab2e32fffc65b1b7)
slot=0 file=/tmp/vt-data/trie/content-shards/00000.jsonl
verified rows=1
{"kind":"sdhash","hash":"355c1edf87e468575735b6691b832d8a6a18e2eb0c8437c684ad8ed8437c336209221402524b2a8e728c0f80d02a5393","name":"dpvanjq5rf4-odysee","claim_id":"54100d9ecf7eb52667115b08625f61e83503180b"}
```

The runnable copies of every example below live in `docs/examples/`:
`lookup_content.sh`, `lookup_content.py`, `lookup_content.mjs`, `lookup_token.sh`,
`lookup_entity.sh`, `lookup_channel.sh`, `lookup_uri.sh`,
`lookup_name_prefix.sh`, `lookup_name_prefix.py`, and `search_tokens.py`. The bash
ones need `sha256sum` and `jq`; the Python ones need nothing beyond the standard
library; the JavaScript one needs Node with `node:crypto` and `node:fs`.

## The other situations, in bash

The slot recipe above changes only its domain, bit count, and key field for each
view. The runnable scripts show three more shapes.

Token lookup keeps the same steps and prints one line per matching row. A slot
file holds rows for several keys, so filtering after the checksum matters:

```
$ ./lookup_token.sh /tmp/vt-data "mgtale battles"
slot=8 file=/tmp/vt-data/trie/token-shards/00008.jsonl
verified rows=4 (each token keeps its newest entries only)
{"token":"mgtale battles","name":"battaglie-all'ultima-schivata-mgtale","claim_id":"f98d2675f62e9d765cdc65e1f987a68196007c1f","height":2249689}
```

Entity lookup returns every record under one name, with the winner flag on the
claim that currently wins it:

```
$ ./lookup_entity.sh /tmp/vt-data "a-broken-spirit,-a-contrite-heart-and"
slot=16082 file=/tmp/vt-data/trie/entities-shards/16082.jsonl
verified rows=1
{"name":"a-broken-spirit,-a-contrite-heart-and","claims":[{"claim_id":"af86f8cdbc3e2a4928a3c8f8bc37a2c956e2728b","winner":true,"records":[...]}]}
```

The `records` array above is elided for length. Each record is one event row: height,
tx id, vout, op, name, claim id, value length and sha256, amount, and the sign
outpoint when the event carries one.

Name prefix browsing does not use slots. The name directory lays rows in chunks of
a fixed byte size in global lowercase order, and its manifest lists the first name
of every chunk as a boundary. jq computes which chunks a prefix spans: open at the
last boundary at or below the query, continue while each later boundary still
carries the prefix. Each fetched chunk is checked against its own header before
its rows are trusted.

```
$ ./lookup_name_prefix.sh /tmp/vt-data "dpv"
chunks=4 walk=(0) prefix=dpv
{"name":"dpvanjq5rf4-odysee","claim_id":"54100d9ecf7eb52667115b08625f61e83503180b","height":2249472}
```

The bash variant folds case ASCII-only, because shell tools cannot reproduce the
writer's Unicode `strings.ToLower` order. It refuses a prefix containing non-ASCII
characters and points at the Python example, which folds with `str.lower` and walks
the same boundaries:

```
$ ./lookup_name_prefix.sh /tmp/vt-data "¿no-sabes"
prefix contains non-ASCII characters; use lookup_name_prefix.py instead

$ python3 lookup_name_prefix.py /tmp/vt-data "¿no-sabes"
chunks=4 walk=[3] prefix=¿no-sabes
{"name": "¿No-sabes-qué-hacer-con-las-claras-de-huevo_-¡Esta-tarta-te-dejará-sin-palabras!-Tarta-Pavlova.", "claim_id": "f3a0d18c932a64c9dc7a34a15fffcce857ce6353", "height": 2249697}
```

The mixed-case prefix lands in chunk three and returns the name as stored, with
case preserved. Python folds case with a full lowercase mapping, which agrees
with the writer's simple mapping on every character except a few whose lowercase
expands to two code points; the script refuses a prefix containing one, and a
boundary containing one could still be ordered differently from the writer's.

## Content kinds, including torrent hashes

Content pointer rows carry a `kind` field beside the hash. The decoder reads three
kinds from claim values: `sdhash`, `hash`, and `btinfohash`. A torrent infohash
query uses the same content view with the infohash string as the key; add
`select(.kind == "btinfohash")` to the row filter when you want only torrent rows.
In every era measured so far (about 9,300 decoded values across four windows) no
claim carries a `btinfohash` row, and raw byte searches for `magnet:?xt=urn:btih:`
and `btih` found nothing, so such lookups return none until chain data includes
them. The view is ready for them; the chain is not.

## Channel and uri lookups

The channel view answers "what did this channel publish", keyed by the channel's
claim id. Rows appear only where a signed envelope named a signing channel whose
keys were in coverage, so a narrow window can legitimately leave the view empty:

```
$ ./lookup_channel.sh /tmp/e2e-token3 23eb25d64df09402bd7850fa2097370a87533160
slot=52 file=/tmp/e2e-token3/trie/channel-shards/00052.jsonl
verified rows=1
{"channel":"23eb25d64df09402bd7850fa2097370a87533160","claim_id":"7162bb3f34a71be6d7a35a7ea0f77bfe203a8cc4","name":"20261218VE-720-DIVERS-Géopolitique-Profonde---Exclu-GPTV-Fabrice-Di-Vizio-lance-le-débat-du-siècle-face-à-Sylvain-Durif","height":2249283}
```

The uri view answers "what does this stored locator resolve to", keyed by the exact
url string. It stores what clients wrote, with no scheme parsing, no case folding,
and no normalization, so a variant form is a different key and reads as no rows:

```
$ ./lookup_uri.sh /tmp/vt-data "lbry://dpvanjq5rf4"
slot=8343 file=/tmp/vt-data/trie/uri-shards/08343.jsonl
no rows carry this uri; try another textual form of the locator
```

That empty read is the verified behavior on data where no claim carries a source
url yet. A client holding a variant re-encodes the locator and tries that form;
resolution of schemes and content identifiers stays the client's job.

## Search and autocomplete as a client

Two shapes of query exist in this archive: type-ahead over names, and word search
over tokens. Neither scans the event log, and neither downloads an index sized by
the slot count.

### Autocomplete over names

1. Fetch the manifest once per session and keep what the walk needs in memory.

```python
manifest = json.load(open(os.path.join(data_dir, "trie", "name-shards-manifest.json")))
boundaries = [b.lower() for b in manifest["boundaries"]]
chunks = manifest["chunks"]
```

2. Lowercase and trim what the user typed.

```python
low = typed.strip().lower()
```

3. Open the walk at the last boundary at or below the query, then continue while
   each later boundary still carries the prefix.

```python
start = max(bisect_right(boundaries, low) - 1, 0)
walk = [c for c in range(start, chunks)
        if c == start or boundaries[c].startswith(low)]
```

4. Verify each chunk against its own header before trusting its rows, then keep
   rows whose lowercased name carries the prefix. Suggestions stay in the stored
   order: one lowercase run per name, casing preserved.

```python
raw = open(chunk_path, "rb").read()
head, _, body = raw.partition(b"\n")
header = json.loads(head)
if hashlib.sha256(body).hexdigest() != header["sha256"]:
    raise SystemExit(f"chunk {c} checksum mismatch")
rows = [json.loads(line) for line in body.splitlines()
        if line and json.loads(line)["name"].lower().startswith(low)]
```

5. Refining the query only narrows the walk, so chunks already fetched for a
   shorter prefix are reusable for the longer one; cache them by chunk index.

### Word search over tokens

1. Split the query into words and lowercase and trim each, matching how tokens are
   indexed.

```python
tokens = [w.strip().lower() for w in query.split()]
```

Two key forms sit in the index, and the query has to pick one. Whole tags are
stored lowercased and trimmed with punctuation intact, so `ak-47` matches a tag
spelled exactly that. Title words are maximal runs of letters and digits after
lowercasing, so a title phrase contributes one key per word and its punctuation
never appears in a title key; the same text split as two words queries two keys.
The writer's split is worth mirroring when you extract phrases yourself. Go tests
`unicode.IsLetter` and `unicode.IsDigit`, which are the Unicode categories `L*`
and `Nd`; Python's `isalpha` and `isdigit` are not those tests (`²` is a digit to
`isdigit` but a separator to `IsDigit`), so the mirror asks for the categories:

```python
import unicodedata

def title_tokens(title):
    runs, cur = [], ""
    for ch in title.lower():
        cat = unicodedata.category(ch)
        if cat.startswith("L") or cat == "Nd":
            cur += ch
        elif cur:
            runs.append(cur)
            cur = ""
    if cur:
        runs.append(cur)
    return runs
```

That is the writer's rule character for character: `²` splits a run, letters and
Nd digits join one.

2. Resolve each word to one slot and verify its body against the header before
   using any row. The placement line is the same formula every slot view uses:

```python
slot = int.from_bytes(
    hashlib.sha256((DOMAIN + tok).encode()).digest()[:2], "big"
) & ((1 << BITS) - 1)
```

3. A word carries a claim when the claim's rows include the word as typed (the tag
   form) or, when the word contains separators, every title run of it; a claim
   survives the query only if it survives every word. The newest height wins.

```python
sets = [{r["claim_id"] for r in rows} for rows in per_token]
common = set.intersection(*sets)
best = {}
for rows in per_token:
    for row in rows:
        cur = best.get(row["claim_id"])
        if cur is None or row["height"] > cur["height"]:
            best[row["claim_id"]] = row
```

4. Sort newest first, then resolve display fields for each hit with an entity or
   winner lookup if you need more than name and claim id.

```python
hits = sorted((best[cid] for cid in common), key=lambda r: (-r["height"], r["claim_id"]))
```

### What word search does not give you

- Each token keeps only its newest entries, so a very common word can drop older
  claims from a result before any intersection happens.
- Tokens mix title words and whole tags with no position or phrase information. A
  two-word query matches documents carrying both anywhere, in any order.
- A word that matches nothing reads as no rows for that slot, which empties the
  intersection; report it as no results rather than an error.

The runnable example implements the four steps above:

```
$ python3 search_tokens.py /tmp/vt-data "géopolitique" "trump"
{"claim_id": "d2e9702b32a9d6b9c2ca6bd30212e61c4ba6a9f2", "height": 2249480, "name": "20261220DI-720--DIVERS--Géopolitique-Profonde---Trump-cède-à-l'État-Profond-et-enterre-les-dossiers-Epstein"}
```

One claim in this window carries both words, and the result is sorted newest
first. A word the index does not carry at all exits with its name; a word the
index carries but that shares no claim with the others prints no rows.

## Limits a client should know

- The token view caps each token to its newest entries. A lookup returns the newest
  rows for a word, not every claim that ever carried it.
- The channel view is cryptographic, not a value field. Items whose signing key was
  not in coverage yet, items with no usable sign outpoint, and items whose
  signature fails are left out. A channel that later updates its certificate keeps
  both sets of rows under the same id.
- The uri view stores urls exactly as decoded, with no scheme parsing, no case
  folding, and no normalization. Two textual forms of one locator are two rows; a
  reader holding a variant re-encodes and tries that form. No claim in any era
  measured so far carries a source url, so the view starts empty.
- Winners are only as complete as the coverage below them. An archive that starts
  above genesis has views that start at its floor too.
- A slot or chunk that is missing on disk reads as no rows, not an error; the
  producer rebuilds inconsistent state from verified coverage. A body whose checksum
  disagrees with its header is never trusted.

## Published views over a target

When the daemon catches up to the source tip it publishes one snapshot batch:
every sharded projection file with its manifest, the name directory chunks, and
the index files, as logical artifacts (`shard-slot`, `name-chunk`, `trie-view`,
`index-view`). Monolithic view files -- `winners.jsonl`, `entities.jsonl`,
`checkpoint.gob` -- are never published: a reader verifies slots against their
manifests, never whole views. The snapshot digest covers every artifact digest
in path order, so an unchanged snapshot ships nothing and each target's ledger
records a digest once.

The publication mode is a measurement, not a preference. One 1000-block window
dirties 37,325 shard-slot files (2.43 GB) plus index files (3.33 GB); per-window
byte shipping was rejected because a copy driver would pay that per range. A
snapshot is published once the chain is caught up, which for an archive is every
time the scan finishes a pass over the source.

A client reads a published slot over HTTP and verifies it the same way as a
local one; `docs/examples/fetch_view_slot.sh`, `.py`, and `.mjs` do both against
a served mirror:

```bash
docs/examples/fetch_view_slot.sh http://127.0.0.1:8099 <token>
python3 docs/examples/fetch_view_slot.py http://127.0.0.1:8099 <token>
node docs/examples/fetch_view_slot.mjs http://127.0.0.1:8099 <token>
```


## Reproducing these outputs

Point a scan at the bundled fixture and let it run to the fixture tip, then read the
directory it wrote:

```yaml
source:
  type: fixture
  dir: internal/source/testdata/blocks
scan:
  data_dir: /tmp/archive-read
  start: 145000
  depth: 11
```

The figures above come from a larger fixture window (heights 2249427 through
2249726) fetched from the live chain into a local directory; the recipe is the same
at any coverage.