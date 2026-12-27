# ADR-010: The Audit Key in AWS KMS

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** @kpdagrt22

## Context

The audit key was a setting of the gateway. Whoever reads the settings can read every record and forge new ones. Security teams ask who may use a key and want to see each use. AWS KMS answers both, but each request takes some milliseconds and has a price, and [ADR-003](ADR-003-envelope-encryption-and-append-only-audit.md) has a key of its own for each record.

## Decision

- **A data key for an hour, and not a request for each record.** KMS creates it. The gateway keeps it in memory and encrypts the keys of the records with it. A report about 90 days then needs about 2,000 requests for each gateway instead of one for each record.
- **Each record contains the data key as KMS encrypted it.** So a record needs nothing but itself and KMS, also in an [archive](ADR-009-archive-of-old-audit-records.md). There is no table of keys that somebody could lose or change.
- **The gateway only needs `kms:GenerateDataKey`.** It never reads records while it runs. `kms:Decrypt` is for the people who may read the audit trail.
- **Only KMS keys from the settings.** Reading always names the ARN. Otherwise, somebody who can write to the database could add records with a KMS key of their own, and these would look real.
- **The event and the agent still protect each record,** because the data key encrypts its key together with them. KMS itself only gets a fixed encryption context, so that a policy can ask for it.
- **A running gateway survives an outage of KMS for a day** with its last data key. It does not start without KMS, so that a wrong permission shows up at the first start.

## Alternatives

- **A request to KMS for each record,** with the event and the agent in the encryption context. CloudTrail would show each record that somebody read. But each call of an agent would wait for KMS, and reading a million records one after the other would take hours.
- **AWS Encryption SDK.** It has a cache for data keys too, but another format, and we would still need our own for keys without AWS.
- **KMS decrypts the setting once at the start.** Easy, but then the key is in the memory of each gateway forever, and the gateway could read all old records.
- **Vault or the KMS of another cloud.** The interface allows it. Nobody has asked for it yet.

## Consequences

- Whoever takes over a running gateway gets the data key of the last hour, and can read the records that were encrypted with it. Older ones are safe if the role has no `kms:Decrypt`.
- Each record is about 200 bytes larger.
- The binary contains the AWS SDK.
- The hashes for redacted arguments need a secret that stays the same. Without a key in the settings, it comes from the signing key.
- The signing key for tokens is still a setting. KMS can sign with Ed25519 too, but each new token would need a request.
