# ADR-009: Archive of Old Audit Records

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** @kpdagrt22

## Context

Nobody can delete from the audit table, so it grows forever. Companies have rules on how long to keep records. And since [ADR-008](ADR-008-numbered-audit-records.md), each deleted record looks like an attack, which is the point of it.

## Decision

- **Two steps with a file between them.** `archive -before` writes old records to standard output, `archive -remove` reads the file and deletes what is in it. The operator stores the file in between, in whatever place they trust.
- **The file has the records as they are in the database,** so still encrypted. It needs no other protection for its content than a backup of the database, and an auditor can read it with the key alone.
- **Only what is in the file gets deleted.** The file needs its end line with the number of records and a checksum. The gateway must be able to decrypt each record in it, and the content in the database must be the same.
- **An encrypted record says what was archived,** as ranges of positions per chain. The check does not report these as missing. It is written before the deletion, so an interruption only leaves records in both places.
- **This record repeats what the earlier ones said,** also about the ends of chains. So only the newest one has to stay in the database, and old ones can go into the next archive.
- **The deletion switches the trigger off inside of its transaction.** That needs the owner of the table and locks out everybody else who writes, so it deletes 500 records at a time.

## Alternatives

- **Upload to S3 from the gateway.** One command less, but every cloud needs its own code and permissions, and a gateway that can write to the archive is one more way into it.
- **A setting that tells the trigger to allow the deletion.** No lock on the table, but then every user who may delete could set it. Today, only the owner can get around the trigger.
- **A partition per month,** which PostgreSQL can remove at once. Faster for very large tables, but the existing table would have to be rebuilt, and the check that each record is in the file would be lost.
- **Delete without an archive.** The rules of a company may want that after some years. For the archive, a bucket can do it with a lifecycle rule.

## Consequences

- An archive needs the key for as long as somebody has to read it. Replacing the key (#49) has to keep the old one for reading.
- Whoever has the key and the database can write a false record about an archive. They could forge any record before, too.
- Ranges for each chain stay in the newest record forever, about 50 bytes for each start of a gateway.
- The gateway does not start this by itself. A scheduled job can.
