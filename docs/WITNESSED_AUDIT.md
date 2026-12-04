# Peer-witnessed audit logs

`--audit-chain` makes every record in the JSONL log carry a SHA-256 link to
the record before it, so an edited or deleted record breaks the chain. But the
chain has no secret key. Someone with root on the node can:

- cut records off the end (the shorter file is still a valid chain),
- rewrite records and recompute every hash after them, or
- delete the file and start a fresh, valid chain.

The file alone cannot show any of these. Peer witnessing closes the gap by
keeping proof of the log on **other machines**.

## How it works

1. Every 2 s each agent reads the head of its own chain: chain ID (the hash of
   record 1), record number, and hash. The head goes into the node's fleet
   summary.
2. Fleet gossip (`--fleet-peers`, every 10 s) carries the head to peers. Each
   peer stores a **receipt**: "node X, chain C, record N had hash H, seen at
   time T". A head anchors every record before it, because the hash of record N
   covers the whole chain up to N.
3. While gossip runs, peers compare each new head with the last one they saw:
   - **rollback**: same chain, lower record number, newer summary -> CRITICAL
     `audit-witness-conflict` alert.
   - **fork**: same chain and record number, different hash -> CRITICAL alert.
   - **new_chain**: the node started a different chain (log deleted or
     rotated) -> notice on stderr and in the witness log.
4. Later, anyone can check a log against the receipts:

```bash
kguard audit verify --log web-01.jsonl --witness db-02-witness.jsonl,http://10.0.0.3:9090 --node web-01
```

It fails when a witnessed record is missing (truncation or rollback), when a
witnessed record has a different hash (rewrite), when witnesses disagree with
each other, when witnesses recorded a rollback or fork, or when witnesses hold
receipts for `web-01` but none for this file (replaced log).

The agent also continues the existing chain when it restarts and appends to
the same `--log` file (`audit chain resumed at record N`), so one file is one
chain.

## Running it

```bash
# on every node (at least two), each listing the others as peers
sudo kguard run --audit-chain --log /var/log/kguard/kguard.jsonl \
  --fleet-peers http://10.0.0.3:9090,http://10.0.0.4:9090 \
  --witness-log /var/log/kguard/witness.jsonl
```

- `--witness-log` stores at most one receipt per peer every 30 s, plus every
  conflict, plus the newest head of every peer on shutdown.
- `GET /api/v1/fleet/witness` serves the receipts held in memory (the last 64
  per peer) and the conflicts found.
- Keep witness logs as long as the audit logs they protect (CERT-In asks for
  180 days).

## Example

From a local run (`web-01` writes 8 records, `db-02` witnessed up to record 6):

```
$ kguard audit verify --log web-01.jsonl --witness db-02-witness.jsonl --node web-01
OK: verified 8 hash-chained audit record(s) in web-01.jsonl
    chain 3c4c3369eaa7cabb, newest record 8
    6 witness receipt(s) from 1 peer(s) [db-02] match; witnessed up to record 6
    records 7-8 are hash-chained but not yet witnessed

# attacker rewrites records 3-8 and recomputes every hash
$ kguard audit verify --log tampered.jsonl
OK: verified 8 hash-chained audit record(s) in tampered.jsonl
$ kguard audit verify --log tampered.jsonl --witness db-02-witness.jsonl --node web-01
kguard: audit verification failed: record 3: hash 55df3c8759d54e2e does not match
the witnessed hash c97060a5117cc6ef (log was rewritten after it was witnessed)

# attacker deletes records 5-8
$ kguard audit verify --log cut.jsonl --witness db-02-witness.jsonl --node web-01
kguard: audit verification failed: log ends at record 4 but witnesses saw record 6
(log was truncated or rolled back)
```

## Limits (do not over-claim)

- Records written after the last gossip round before an attacker stops the
  agent (up to ~12 s) are not witnessed yet.
- A node with no peers has no witness.
- Receipts are not signed. A malicious peer could relay a false head for
  another node; this shows up as a conflict or a failed verify, never as a
  clean pass. Signed heads are on the roadmap.
- Witnessing proves the log was not changed after it was witnessed. It does
  not prove the records were true when written (see `THREAT_MODEL.md` §6).

## Tests

- `internal/output/chain_test.go`: resume across restarts; full rewrite and
  truncation pass the plain check but fail against checkpoints.
- `internal/fleet/witness_test.go`: receipts over gossip and real HTTP;
  rollback, fork and new-chain detection; stale relays not flagged; rate limit
  and flush.
- `cmd/kguard/audit_witness_test.go`: end-to-end verify for clean, rewritten,
  truncated and replaced logs, conflicts, and disagreeing witnesses.
