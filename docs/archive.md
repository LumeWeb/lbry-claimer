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

1. Fetch `trie/name-shards-manifest.json` once per session and keep the chunk count
   and the lowercased boundaries in memory.
2. Lowercase and trim what the user typed.
3. Binary-search the boundaries for the last one at or below the query; that opens
   the walk. Continue while each later boundary still carries the prefix.
4. Verify each fetched chunk against its own header before trusting its rows, then
   keep rows whose lowercased name carries the prefix. Suggestions come back in the
   directory's stored order: one lowercase run per name, casing preserved.
5. Refining the query only narrows the walk, so chunks already fetched for a
   shorter prefix can be reused for the longer one.

The cost is one manifest plus the walked chunks. No hash placement is involved;
the directory's whole design exists to make this walk cheap.

### Word search over tokens

1. Split the query into words and lowercase and trim each, matching how tokens are
   indexed.
2. Resolve each word to its slot with the placement formula, fetch it, and verify
   the body against the header.
3. A claim survives only if every word's rows carry it. Keep the newest height per
   claim and sort by height, newest first.
4. Resolve display fields for each hit with an entity or winner lookup if you need
   more than name and claim id.

One slot per word is the whole fetch cost. A single word lists its rows newest
first rather than ranked; relevance ordering is the client's job.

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
{"claim_id": "0497a127bec42c41bff4965c05919ad21e6f89d7", "height": 2249726, "name": "20261221-ALEX-JONES-TWO-720p"}
{"claim_id": "56531364ab66f5757030f9f904763812cc7c4e3d", "height": 2249723, "name": "Entretien-exclusif-et-passionnant-avec-François-Asselineau"}
{"claim_id": "e063dd7c945e09a5b0c3c34eff847787fefa6be9", "height": 2249681, "name": "🌐-El-cerco-reventado-en-Ormuz--Irán-rompe-el-bloqueo-naval-de-Washington-y-pone-a-Trump-entre-la-espada-y-la-pared"}
{"claim_id": "5ffc86ec1c290b673ccd8da1dc68d1b0eb70184d", "height": 2249673, "name": "Vijay-Prashad--Trump-ne-peut-pas-envahir-l’Iran--Pakistan,-Irak-et-talibans-ont-fermé-la-porte"}
{"claim_id": "73ad45e2c8c0bf426582fb9abda4437f14226b15", "height": 2249635, "name": "Why-President-Trump-Must-Wait-Until-January-3-to-Move-on-Democrats-Election-Fraud"}
{"claim_id": "f1277f519057ab64cf5ccaeb25824d02d26f6075", "height": 2249599, "name": "trump-não-deve-reconhecer-lula-como"}
{"claim_id": "6e2ed5a1dcddb1f798f317759d9691b490f03ddb", "height": 2249537, "name": "16-9_261221_SM_Peskow-Dmitrijew_AP"}
{"claim_id": "cf72ad2812cefb7051a5057a1d6d471ef5f39c04", "height": 2249534, "name": "Kfj7"}
{"claim_id": "626b6568c00f5aa2ea4bae62366baed5d8641c39", "height": 2249483, "name": "HAUNTED-BY-EPSTEIN--Trump-humiliated--His-veto-vetoed--The-King-v-Burnham--Israel-right-riots"}
{"claim_id": "86258a063bbb7d050dcb1e414efd60a9d21e82f8", "height": 2249483, "name": "20261220DI-720--DIVERS--Géopolitique-Profonde---Macron-humilie-Moscou-et-déclenche-une-grave-crise-diplomatique"}
{"claim_id": "c847b456c8f25326756d9653033459696c349261", "height": 2249480, "name": "INTERVIEW-When-Donald-Trump-refuses-to-release-the-files-thats-pretty-much-the-end-of-him"}
{"claim_id": "d2e9702b32a9d6b9c2ca6bd30212e61c4ba6a9f2", "height": 2249480, "name": "20261220DI-720--DIVERS--Géopolitique-Profonde---Trump-cède-à-l'État-Profond-et-enterre-les-dossiers-Epstein"}
{"claim_id": "d33751d745c3aacca9a39fbe63f864624392304c", "height": 2249465, "name": "20261219SA-720--DIVERS--Géopolitique-Profonde---Exclusif,-Grimault-dénonce-les-mensonges-des-Illuminati-et-des-Francs-Maçons"}
```

Thirteen claims carry both words in this window, newest first. A word that matches
nothing exits with the names of the missing words instead of printing results.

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