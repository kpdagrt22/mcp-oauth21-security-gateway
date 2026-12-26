# ADR-008: Numbered Audit Records

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** @kpdagrt22

## Context

Database triggers stop changes to the audit trail ([ADR-003](ADR-003-envelope-encryption-and-append-only-audit.md)), but an administrator of the database can switch them off. Changed records no longer decrypt. A deleted record left no trace.

## Decision

- Each record has a chain and a position in it. Both are columns, and both are part of the encrypted content. Without the key, nobody can write a record that fits into a gap.
- **Each gateway has its own chains,** at most four, and writes the records of a chain one after the other. It takes the next number only after the database confirmed the last one, so a crash leaves no gap. Several gateways need no lock and no common counter.
- **After a failed write, the chain ends.** The database may have stored the record all the same, so its number is not free. The next record starts a new chain.
- **The end of a chain** has no gap if somebody cuts it off. Two things show it:
  - Each audit line in the log has the chain and the position. `audit -verify -log` compares them.
  - The first record of each gateway contains the length of the chains of the last 30 days. When a pod stops, another one usually starts.
- A canceled request does not cancel its record. Otherwise an agent could avoid it by hanging up.

## Alternatives

- **A fingerprint of the previous record in each record,** as in a hash chain. It helps if the reader does not have the key. Here, the encryption already proves who wrote a record, so a number is enough and there is less to get wrong.
- **One chain for all gateways.** Easier to explain, but each record would wait for a lock in the database, also between pods.
- **A signed checkpoint every few minutes.** It finds a cut-off end earlier without the log. It can be added if somebody cannot collect logs.
- **A ledger or a bucket with object lock.** Stronger, because nobody can delete there. That is the plan for the archive (#48).

## Consequences

- A gateway writes at most four records at the same time.
- The newest records are only safe with a log that the database administrator cannot change.
- The check reads and decrypts every record, so it takes longer as the trail grows.
- Whoever has the key can forge records. A key service (#49) makes that harder.
- Records from before version 0.3.0 have no number. The check reports how many there are.
