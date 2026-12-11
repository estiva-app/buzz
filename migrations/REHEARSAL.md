# Migration rehearsal for the December 2026 catch-up (BUZ-2)

Upstream's migrations since the last catch-up, run on a copy of production
before the merge, so the deploy cannot stop the relay. Run on 11 Dec 2026.

## What was run

- **Upstream commit:** `6ceb682bbe` (block/buzz `main`, 11 Dec 2026). The
  merge (BUZ-3) takes exactly this commit; a later one gets its new
  migrations rehearsed the same way first.
- **Since:** `6861e18a86`, the last catch-up (buzz#34). 65 migration files:
  `0074`–`0126` and 12 timestamped ones.
- **The copy:** `pg_dump -Fc` of production restored into a throwaway
  `postgres:17-alpine` container on the box (193 MB, 47,560 events, 83
  migrations applied up to `1010`). No data left the box, and the dump and the copy
  were deleted once the rehearsal ended. The way back past this catch-up is
  a dump taken minutes before the deploy (FORK.md, "Undo is forward only"):
  BUZ-3 takes it, keeps it root-only on the box, and deletes it once
  production is verified on the merge, so deleted data is not kept longer
  than the rollback needs.
- **The run:** upstream's own runner, `buzz_db::migration::run_migrations`, at
  `6ceb682bbe` with our `1001`–`1010` files added byte for byte, called as the
  relay calls it on start.

## Result

All 65 ran, in 8.6 s for the whole run and 5.8 s in the migrations
themselves; every row has `success = t`, and our ten rows were untouched. The
slowest took 168 ms: none came near its lock (1 s) or statement (5 s) budget,
so no index needs building out of band, except the one below.

- **Duplicate names (`0083`).** On 11 Dec production held four names shared
  by listed open channels, all QA-1's throwaway probe teams (ATO-2, HIGH-6).
  The seven newer ones were renamed with a number, by QA-1 through the relay;
  the private HIGH-6 team was renamed through its team, and its front followed.
  Count after: 0 rows, and no front differs from its team.
- **Before the merge:** run `scripts/maintenance/prebuild_channels_listed_name.sql`
  on production, on the day, after the count reads 0. From then the database
  refuses a duplicate, and `0083` only verifies the index.
- **Rehearsed too:** the prebuild run on a fresh copy, then the migrator:
  `0083` found the prebuilt index valid and its definition exact, and
  recorded success (88 ms).
- **Timing caveat.** The copy had no traffic. On deploy the box's
  `/opt/buzz/update.sh` runs `docker compose up -d --force-recreate relay`,
  which stops the old relay before the new one starts and migrates, so no
  relay holds a lock then. A migration that sets a lock budget refuses when
  it runs out; one that sets none would wait.

## Forward undo

`scripts/maintenance/forward-undo/` holds one draft per upstream migration
that drops a guard our own writes leaned on (FORK.md, "Our writes"). Each was
captured from production's schema before migrating, then applied on the
migrated copy inside a transaction and rolled back: all seven apply together in
148 ms, restore 34 triggers and the five keys our writes use, and leave
nothing behind. In the same transaction, writes went through each restored
trigger (`buz2` writes to channels, members, a message and a 39002 roster):
ordinary writes pass, and a write to a missing community or a channel moved
to another community is refused, where the copy without the undos allows
both. The first run caught the fence calling `community_deletion_lock_key()`,
which `0094` drops; the `0090` draft now restores it first.

| Draft | Restores | Left out |
| --- | --- | --- |
| `0089` | the commit-time floor on events; inert unless `buzz.created_at_floor` is set, which upstream's relay no longer does (it checks the floor in code) | |
| `0090` | the write fence on 31 tables, with its functions and `community_deletion_lock_key()` | `delivery_log`, `subscriptions`: upstream drops both tables later |
| `0095` | the roster trigger on 39002 snapshots | |
| `0096` | `trg_channels_community_id_immutable` | upstream's community-deletion guards: ours never touch them |
| `0102` | five keys from members, read frontiers, threads and an agent's owner | |
| `0103` | nine keys from our tables' rows to their community | |
| `0104` | events to their community, added in one checking step (Postgres refuses `NOT VALID` on a partitioned table) | `delivery_log`: dropped later |

A draft is used only if the merged relay needs that guard back: copy it into
`migrations/` as a new timestamped migration and release it. Never roll the
image back.

## Each migration's time on the copy

From `_sqlx_migrations.execution_time`.

| Version | Migration | ms |
| --- | --- | --- |
| 74 | user deletion fences | 102.3 |
| 75 | invite revocation | 95.3 |
| 76 | artifact revision lookup | 77.3 |
| 77 | artifact sync timestamps | 78.9 |
| 78 | artifact sync indexes | 78.7 |
| 79 | nip fi verified profiles | 74.7 |
| 80 | channel auto join | 73.2 |
| 81 | nip fi profile head names | 72.9 |
| 82 | community auth upgrades | 81.0 |
| 83 | channels listed name unique | 90.2 |
| 84 | default channel recovery | 77.2 |
| 85 | community auth policy | 79.3 |
| 86 | private media | 151.6 |
| 87 | workflow run cause | 81.7 |
| 88 | validate workflow run cause | 83.8 |
| 89 | retire created at floor | 86.7 |
| 90 | retire community write fence | 93.1 |
| 91 | drop nip rs mesh migration triggers | 97.1 |
| 92 | media evidence indexes | 112.9 |
| 93 | push gateway installation platform | 74.4 |
| 94 | drop plain sql functions | 76.6 |
| 95 | retire channel roster trigger | 78.5 |
| 96 | drop single table guards | 83.1 |
| 97 | community artifact expand | 119.5 |
| 98 | community artifact unexpand check | 79.3 |
| 99 | community artifact unexpand validate | 73.7 |
| 100 | community artifact unexpand | 86.4 |
| 101 | drop push gateway delegation fk | 80.7 |
| 102 | drop tenant reference fks | 114.1 |
| 103 | drop community fks | 115.2 |
| 104 | drop event table community fks | 95.4 |
| 105 | push gateway delivery request in flight | 74.1 |
| 106 | search outbox | 88.2 |
| 107 | search backfill | 78.6 |
| 108 | search index version | 73.5 |
| 109 | entity deletion submitted stage | 77.0 |
| 110 | search outbox parked | 81.8 |
| 111 | media upload lease attribution | 76.8 |
| 112 | relay invites optional expiry | 75.9 |
| 113 | search index generations | 89.6 |
| 114 | nip fi disconnects | 95.0 |
| 115 | community require relay membership | 77.1 |
| 116 | channel admin adds | 78.9 |
| 117 | scheduled sends | 95.6 |
| 118 | activity | 94.1 |
| 119 | activity indexes | 130.0 |
| 120 | media backfill requests | 77.7 |
| 121 | group channel type | 75.8 |
| 122 | group names unique | 80.1 |
| 123 | per message read | 78.6 |
| 124 | per message read index | 81.9 |
| 125 | search outbox generation | 76.8 |
| 126 | search index generations promoted at | 79.8 |
| 20261209165600 | outbox | 89.2 |
| 20261209165700 | workflow run channel | 85.1 |
| 20261209170200 | governance audit indexes | 132.1 |
| 20261209170201 | git repo authority | 74.5 |
| 20261209170202 | git grants | 83.9 |
| 20261209170203 | git grants revoke event | 79.7 |
| 20261209170204 | git audit lookups | 167.5 |
| 20261209173346 | drop delivery tables | 133.2 |
| 20261209182216 | user deletion resubmission | 77.1 |
| 20261209192103 | channels auto join index | 76.7 |
| 20261209213638 | backfills | 83.9 |
| 20261209224848 | backfill audit | 82.6 |
