# Our fork and upstream Buzz

`estiva-app/buzz` (`nfb-demo-kinds`) against `block/buzz`, written for the
catch-up from merge base `6861e18a86`, compared with upstream `1d7cca83ec`
(11 Dec 2026). Kept current by the monthly `/catch-up` run: last compared with
upstream `5414efb66c` (14 Dec 2026), merge base `6ceb682bbe`.

**The default is to move to upstream's way.** A keep names its reason: an
Accepted decision record, or something upstream does not do. A later run adds a
row for each new difference and does not argue a kept one again without a new
fact. A move that changes what a person sees or what goes on the wire goes to
Miky first.

## Standing keep list

Records are in
[estiva-docs/decisions](https://github.com/estiva-app/estiva-docs/tree/main/decisions).
Read the one named before touching its behaviour.

| What we keep | Records |
| --- | --- |
| Anyone in the company joins an open team; only its members add someone or mark its spaces | `anyone-may-join-an-open-team-and-only-its-members-add-or-mark` |
| A private team is two rooms, and a team's visibility never changes | `a-private-team-has-a-front-room-and-an-inside-room`, `a-private-teams-id-is-its-inside-room`, `on-a-private-teams-front-anyone-adds-and-only-its-members-change` |
| A team is a group the relay lists; its list names only what its writer could read; it is archived by its field | `a-folder-is-a-group-the-relay-lists`, `only-a-groups-owners-and-admins-make-it-a-folder`, `a-teams-list-names-only-what-the-server-holds-and-you-could-read`, `a-group-whose-file-a-team-lists-stays-open`, `a-team-is-archived-only-by-its-field`, `a-topic-always-has-a-team-and-moves-in-one-action` |
| The Company team, and service keys that are on no team | `every-workspace-has-one-company-folder-the-relay-marks-and-keeps`, `everyone-in-the-company-is-on-the-company-teams-list-and-the-relay-keeps-it`, `a-service-key-is-let-in-but-is-not-in-the-company` |
| A person's agent is with them wherever they are and is never a member beside them | `a-persons-agent-is-with-them-wherever-they-are-and-is-never-a-member-beside-them`, `naming-a-persons-agent-places-its-person`, `the-relay-reads-whose-agent-a-key-is-from-its-current-profile`, `a-persons-agent-is-in-the-company-through-its-person-and-holds-no-workspace-role` |
| A reaction names whose message it reacts to | `a-reaction-names-whose-message-it-reacts-to` |
| A file is its fields, each kept in order by the relay | `every-file-is-an-artifact-the-relay-keeps-in-order`, `a-file-is-its-fields-each-kept-in-order-by-the-relay`, `a-file-can-say-only-admins-write-it-and-the-relay-keeps-to-it` |
| Nobody deletes a whole DM | `nobody-deletes-a-whole-dm` |
| Search matches word starts, quoted phrases and a minus, over current fields | `search-matches-every-word-as-a-word-start`, `a-minus-before-a-phrase-leaves-the-phrase-out`, `search-looks-in-the-base-and-every-field-an-added-app-marks-as-words`, `search-finds-a-file-by-the-words-of-its-current-fields` |
| Refusals start with a reason code; a busy relay says so; a live request hears what asking again would return | `a-busy-relay-says-it-is-busy`, `a-request-kept-open-hears-what-asking-again-would-return` |
| A device copy catches up with NIP-77 | `a-copy-on-the-device-catches-up-with-nip-77`, `a-file-list-catches-up-with-nip-77-too` |
| Read state is served only to its owner | none: SPEC §11.6. Upstream has no rule for it |

## Differences

### Migrations

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| Ours are 1001–1010 | Stopped numbering at 0126; new ones are 14-digit UTC timestamps (#10284), enforced by `just migration-lint` | **Move** for new ones. **Keep** the ten applied ones: their versions and checksums are recorded | Number our next migration with a timestamp; let the lint allow 1001–1010 |
| Triggers and functions in our migrations | No new triggers, functions or foreign keys (`docs/database.md`) | **Move** | No new ones. See "Our writes" below for the checks that move into code |
| `20261221114356` adds `idx_events_conversation_tags`, the tags GIN over kinds 1111 and 9 only | One tags GIN over every kind | **Keep**: upstream stores no kind:1851 changes, whose large tags made our apps' conversation reads by `#A`/`#O` recheck thousands of rows (SAPOCW-7, 21 Dec 2026) | Nothing; production prebuilds it with `scripts/maintenance/estiva_conversation_tags_index.sql` |
| `20261222132429` adds `light_tags` and `light_tags_of` to our own table `file_field_heads` | No such table | **Keep**: a list worked those tags out of every page's whole text on each read, three quarters of its database time (SAPOCW-10, 22 Dec 2026) | Nothing; the relay fills them at its start |
| `20261222190000` lets `relay_members.role` be `app`, and an app is always a `service` | Roles are owner, admin and member | **Keep**: a workspace adds an app by letting its key in with that role, and only such a key's app manifest is to count (SPEC §2.1, WOR-1, 22 Dec 2026) | Nothing; if upstream changes the role check, keep `app` in it |
| `0083` makes listed open channel names unique | Same | **Move** (Miky, 9 Dec: names are unique, archived teams included) | Clear duplicates before it runs |

### Kinds

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| `1111`, `9802`, `1851`, `1853`, `9101`, `30840`, `30842`, `30850`, `30851`, `30852`, `31989`, `31990` accepted with their scope rules | Does not accept them | **Keep**: upstream does not do it | Classify each for erasure (below) |
| `1852` folder command and `30890` folder state | No equivalent | **Keep** | |
| Kind `30841` refused | Accepts nothing there | **Keep** | |
| Edit (`40003`) names exactly one target | Now the same (`single_edit_target`, `EDIT_TARGET_DENIED`) | **Move** | Take upstream's check and drop ours in `ingest.rs`; keep our refusal's test |
| A reaction or deletion whose `h` names another channel | Refused (#9006) | **Move** | Our apps send no `h` there; SPEC §6.5/§6.6 says what an `h` must be |
| File ids are random lowercase uuids, unique across kinds | No file ids | **Keep** | |
| Read state hidden by `read_state_viewer` | `AUTHOR_ONLY_KINDS` works per kind | **Keep** our test, **move** onto upstream's path: call `is_read_state_event` from `is_author_only_event_kind` (`buzz-core/src/kind.rs`). Adding `30078` to the list would hide every app's data. Two more seams: before `LIMIT`, upstream's `push_author_only_visibility` (on `EventQuery.reader`, which replaced the field beside our `read_state_viewer`) returns early when no requested kind is author-only, so it must treat `30078` read state as one; and live delivery (`handlers/event.rs`) | Probe `limit`, `until` and COUNT as another person, on the socket and `/query`; and as QA-2 keep a request open on `kinds:[30078]` while QA-1 reads: nothing arrives |

### HTTP endpoints and settings

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| `GET /api/members` ("who is in the building"), used by Estiva ID | Not offered | **Keep**: upstream does not do it | |
| `/buzz/v1` | Off unless `BUZZ_V1_ENABLED=true` | **Move** (off) | NIP-11 must not advertise it |
| Groups (named lists of people) | On by default (#10277) | **Keep off** (Miky, 11 Dec) | Set `BUZZ_GROUPS_ENABLED=false`; NIP-11 stops listing `buzz-groups`; park for its own project |
| `BUZZ_COMPANY_FOLDER`, `BUZZ_SERVICE_KEYS` | None | **Keep** | |
| `BUZZ_MAX_TIMESTAMP_DRIFT_SECS` and the settable commit-time floor | Floor moved from a trigger into code (#8326) | **Keep** the settings | Check the floor still reads our value |
| `BUZZ_ERROR_TEST_PUBKEYS`, Sentry error reports | None | **Keep**: upstream does not do it | |
| CORS exposes `Retry-After` and `Date` to listed origins | Not exposed | **Keep**: upstream does not do it | |

### Membership and team rules

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| Guests and hidden channels are refused on every channel today (`refuse_unshaped_folder_setting`: `join_role guest`, `unlisted true`, unless built with `guest-and-unlisted`) | Both on (`join_role`, `unlisted`) | **Keep**: a guest crosses "only its members add or mark", and a reaction on an unlisted team would not reach someone outside it | Call our refusal from every upstream path that sets either, the new ones included |
| A non-member never adds someone else (`decide_member_put` in `buzz-core/src/channel.rs`: `actor_role … can_post()`, else `GuestCannotAdd`) | Lets a non-member add on an open channel with the default `join_role = member` | **Keep**: `anyone-may-join-an-open-team-and-only-its-members-add-or-mark` | Keep our line in the conflicting hunk and the `channel_authz.rs` rows that expect `GuestCannotAdd`. Refusing `guest` alone does not keep it |
| Any member adds to a team | New `admin_adds` limits adding to owners | **Keep** on teams; **move** elsewhere | Refuse `admin_adds` on a team only |
| `auto_join` (new people added to a channel) | Relay owner or admin sets it | **Move** | Stays on, as upstream has it |
| Private team front is listed under the team's name | `0083` refuses two listed channels with one name | **Keep** the front listed under its team's name, so `0083` keeps private team names unique too | `pair_private_team_front` and `follow_team_on_front` copy the name, and `0083` would refuse that copy. So a private team's create or rename is checked against every listed name first, with a reason; and the follow writes name and archive separately, so a refused name never stops an archive reaching the front (Miky, 11 Dec: private teams are unique too) |
| A private group can't be made open once others were in it (#9307) | Same | **Move** | Runs after our `visibility-kept`, so a team keeps that refusal and its code |
| Only the owner removes an agent from a DM | Anyone in the DM may (#9727) | **Keep** until twins stage 2 (the agent record) | |
| A hidden DM comes back only when its person opens it | Comes back when someone else in it writes (`unhide_dm_for_recipients`) | **Move** (Miky, 9 Dec) | Check Peek's DM list shows it again after the merge |
| An agent follows its person in every access check | Its own access paths, now including live mentions (#10275) and access caches | **Keep** our one definition | It lives only in the SQL of `get_accessible_channel_ids` (`channel_members.rs`: the owner union and `NOT agent_row_in_team`). Upstream's cached check (`state.rs`, `can_read_channel_cached`) reads two halves, member channels and listed open ones, and no longer calls it: put the agent rule into both halves. Probe within seconds of a change (the cache holds 10 s), and once with an agent row in a team: QA-1's agent reads QA-1's private team, an agent row of its own lets it in nowhere, and it reads nothing there seconds after QA-1 leaves |
| A removed agent stays out; no whole-DM delete; a team's last owner may leave; admins look after an ownerless team | No equivalent | **Keep** | |
| A move writes both teams' lists in one action | No lists | **Keep** | |
| Write-only members (`writer`) | New (#10207): only owners and admins grant it; a writer chats, reacts and edits its own chat, reads nothing and adds nobody | **Keep**: refused on teams (streams and forums); other groups keep it as upstream ships it (Miky, 14 Dec, BUZ-4's Journal Decision "A team never has a write-only member") | `put_members_on` refuses `writer` on a team (`TEAM_TAKES_NO_WRITER`). A writer adds nobody, as a non-member never does (`decide_member_put` takes `can_write_channel`). A writer is not a reader in our agent SQL either: a person's agent never reads where its person is only a writer |
| On a private team's front, a reaction or an edit or delete of one's own words is an add | Upstream now gates reactions, edits and deletes as `ChannelWrite::Chat` | **Keep**: `on-a-private-teams-front-anyone-adds-and-only-its-members-change` | The front rule in `check_channel_membership` takes `Chat` as an add; an author's own edit or delete of a non-chat event takes `for_own_target_kind`, which answers `Add` where upstream answers `Post`, in all three paths (the edit, kind:5 and kind:9005) (catch-up 14 Dec) |

### Reads, search and live updates

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| Tag filters reach SQL before `LIMIT` | Now does this too (#9339, #9342, #10211) | **Move** to upstream's code where it covers ours | Keep ours only for tags theirs leaves out |
| A live request hears what asking again would return | Routes by each filter's own scope (#8519) | **Move**, keeping our record's behaviour | |
| Postgres search with word starts over current fields | Same engine; upstream's OpenSearch changes (#10142, and mapping version 5 keeping message text, #10370) do not reach us | **Keep** | |
| A reaction row names its target's channel | New column `reactions.channel_id` (#10356), filled by a later backfill | **Move** | Our record `a-reaction-names-whose-message-it-reacts-to` is about the event's tags, which do not change |
| NIP-77 reconciliation, field heads, file list, history, forms | None | **Keep** | |
| Subscription ids escaped in live frames | Fixed (#9982) | **Move** | Take theirs (`handlers/event.rs`) |
| Live mentions | New (#10275), off unless `BUZZ_LIVE_MENTIONS_ENABLED`: a request that opts in with `#t: buzz:mentions` hears mentions in every channel its reader may read; kinds `9`, `40003`, `40007`, `46010`, not `1111` | **Move**: off, as upstream ships it | Turning it on is its own change, after the agent rule is in the cached check |

### Build, deploy and operation

| Difference | Upstream | Answer | What the merge does |
| --- | --- | --- | --- |
| Our image (`relay-image.yml`), update timer and `deploy/estiva` | Publishes Block's images and charts | **Keep** | We already pass `BUZZ_SOURCE_SHA`; after the merge, check NIP-11 names the live commit (#9827) |
| Postgres in `deploy/compose/compose.yml` loads `pg_stat_statements` and keeps 4 kB of each statement in `pg_stat_activity` (SWW-1) | Plain `postgres`, no preload, 1 kB | **Keep** | Keep our `command:` on the `postgres` service |
| 13 files touched in `desktop/` and `mobile/` | Removed them | **Move** | Delete ours |
| Erasing an account | Purges the person's messages, reactions, edits and settings; keeps repositories and canvases (#10348); the build fails on an unclassified kind | **Move**, as upstream (Miky, 11 Dec: what a person said goes, comments included; the work they did stays) | Content: add `1111`, as upstream erases its own comments (`45003`). Retained: `1851`, `1852`, `1853`, `9101`, `9802`, `30840`, `30842`, `30850`, `30851`, `30852`, `30890`, `31989`, `31990` |
| Backfill framework and its admin API (#10314, #10317), auto-join index (#9222) | New | **Move** | Run its migrations in the rehearsal |
| Webhook gateway (#10295, #10366) | New | **Move** | We do not deploy it |
| Pins, send later, custom emoji, git governance | New, on | **Move**: they stay on, and our apps do not draw them | Using one in an app is its own project |
| Membership snapshot and public memberships | New, off unless `BUZZ_MEMBERSHIP_SNAPSHOT_ENABLED` / `BUZZ_MEMBERSHIP_PUBLIC_ENABLED` | **Move**: off, as upstream ships it | |
| A named-only channel (a group, a system channel) heard live without naming it in the request | Hears it only when named | **Not carried** (BUZ-3): groups are off and no app reads system channels live | Bring it back with the first app that does |
| Our tests of the reaction commands in `buzz-cli` | Rewrote the commands | **Not carried** (BUZ-3) | Upstream's tests cover them |
| The `/query` search-mode switch (`search_mode: prefix`) | Full text unless the filter asks for prefix | **Keep ours**: every `search` matches words by their start, on a REQ and on `/query` | Upstream's switch and its two tests are removed; a filter's `search_mode` is accepted and ignored |

## Our writes

The checks upstream moved out of the database, and what our own writes must pass
after the merge.

Upstream replaced the write-fence triggers (`0090`) and community foreign keys
with one admission step, `begin_community_write_transaction` or its event
form (below, "admission"). Read from code at `1bfd2c2f3a` against upstream
`1d7cca83ec`: no merge was made and no test run, so **every test below is still
to be written, and the merge passes only with them**.

Which upstream change replaced each database guard these writes leaned on: the
write fence, #8326 (every row); community foreign keys, #9740 (every row but the
front's follow and the private team's copies); `community_id` never assigned,
#8320 and #9398 (front pairing); `require_channel` and `require_user`, #9404
(Company team, its list, agent rows, agent owner, file changes); the commit-time
floor, #8325 (file changes, Company list, team lists); the roster trigger, #8696
(member snapshot). #9399 replaced a workflow trigger, and no write of ours
touches workflows. `file_field_heads`, `file_forms` and `file_search` are ours
and never had a database guard.

| Our write | Check after the merge | Test: do this, and expect |
| --- | --- | --- |
| A front follows its team's name and archive (`follow_team_on_front`) | **None as written**: it writes on the pool. Wrap it in admission | In a fenced community: refused, front unchanged |
| A private team's front is created and paired (`pair_private_team_front`) | Admission | In a quiescing community: refused, no front row |
| A service key is added or marked (`add_relay_member`, `mark_relay_services`) | Admission. Keep `service` and `ON CONFLICT DO UPDATE` over upstream's `DO NOTHING` | Fenced: refused. Marking an existing member sets `service` |
| The Company team is made and marked | Admission. Move the insert after it | A new community has one Company team with one owner. Marking in a fenced one: refused |
| The Company team's list follows the workspace | Admission and the commit-time floor. Set `sync_modified_at` on remove and revive | A removed member's activity and artifact sync report the removal. Fenced: refused |
| An agent's own rows are dropped from a team | Admission. Set `sync_modified_at` | The agent's sync reports the removal. Fenced: refused |
| An agent's owner is read from its profile | `require_user`, admission (not traced on this path) | An owner with no user row: refused, nothing written |
| `file_field_heads`, `file_forms`, `file_search` | Admission. Keep all three in `EXPECTED_SCOPED_TABLES` and `PURGE_SCOPED_TABLES` | Purge a community: no rows left. Write while fenced: refused |
| The hooks that refresh those tables on a delete | **At risk**: upstream moved deletes to `store/event_deletion.rs`, so taking their side drops our hooks | Delete a title change by kind `5` and by `9005`: the old title returns in the list and search, and the deleted words find nothing. Delete a file by an `a` tag (`soft_delete_by_coordinate` → `reindex_file`, upstream's `remove_coordinate_versions_in_tx`): search finds nothing |
| File changes and suggestions | Upstream's insert helpers (floor, `require_channel`) | A change dated 961 s ago, or naming a missing channel: refused |
| Team lists and moves (`30890`) | Admission and the floor | A move whose second write fails changes neither list |
| A private team's copies of its list are removed | Admission | Fenced: refused |
| A private team's member snapshot (`39002`) | `validate_channel_roster_snapshot` | Change members twice: one live snapshot. A list that differs from `channel_members`: refused |

Also for the merge:

- **Scope lint.** Upstream's `buzz-scope-lint` reports errors on our SQL. Mark
  the statements built at run time `// scope-lint: manual:` after reading each,
  and keep `// scope-lint: fleet:` on the large-roster query, which crosses
  communities on purpose.
- **`auto_join` does not know services or private fronts.** Not verified:
  turn it on, add a service key, and expect it on no team.
- **Compile errors expected** where our writes pass a community and upstream's
  helpers take a `WriteScope`.

# Estiva fork migrations

`estiva-app/buzz` (`nfb-demo-kinds`) carries ten migrations of its own on top
of upstream `block/buzz`:

| Version | File | What it does |
| --- | --- | --- |
| 1001 | `1001_comment_fts.sql` | NIP-22 kind:1111 comments are searchable (buzz#18) |
| 1002 | `1002_object_title_fts.sql` | Objects are searchable by title, an issue also by ref (buzz#25) |
| 1003 | `1003_project_name_fts.sql` | A project is searchable by its root `name` as well as `title` |
| 1004 | `1004_company_folder.sql` | `channels.company`: the workspace's Company Folder, one per community (SPEC §3.4) |
| 1005 | `1005_file_search.sql` | `file_search`: the words of each project's current fields, for search (SPEC §6.13) |
| 1006 | `1006_relay_member_service.sql` | `relay_members.service`: a key let in only to do a job, on no team (SPEC §3.4) |
| 1007 | `1007_file_field_heads.sql` | `file_field_heads`: each file field's current change, so a list costs one row per field (SPEC §6.13) |
| 1008 | `1008_file_forms.sql` | `file_forms`: a converted file's first and current form (SPEC §6.15) |
| 1009 | `1009_private_team_front.sql` | `channels.front` / `channels.front_of`: a private team's two rooms (SPEC §3) |
| 1010 | `1010_events_change_file.sql` | `idx_events_change_file`: each change by its file, so a list folds only its files' changes; prebuild it per partition (`docs/estiva-change-file-index.md`) |

## Why 1001 and 1002

They were written as `0035` and `0036`, numbered on from upstream as it was on
27 Aug 2026. Upstream later used both numbers (`0035_relay_operators`,
`0036_relay_admin_actions`). sqlx tracks a migration by version and a sha384
of its SQL, so the same version with different SQL stops the relay at start
(`VersionMismatch`). Fork migrations now start at 1001, so they sort after
every upstream migration and upstream can keep numbering without colliding.

The files are **byte-identical** to the old `0035`/`0036`: only the version
changed, so their checksums (`8f589b33…`, `cb00d5be…`) still match what a
database that ran them recorded.

## Cutover on a database that already ran them as 35 and 36

With the relay stopped, before the first start of an image that carries this
rename:

```sql
UPDATE _sqlx_migrations SET version = 1001
 WHERE version = 35 AND encode(checksum, 'hex') LIKE '8f589b33%';
UPDATE _sqlx_migrations SET version = 1002
 WHERE version = 36 AND encode(checksum, 'hex') LIKE 'cb00d5be%';
```

Each must report `UPDATE 1`. The relay then runs upstream's 35..73 and skips
1001/1002 as applied. Upstream did not touch `search_tsv` after 0033, so running
upstream's later migrations after ours changes nothing ours set up.

## Undo is forward only

Once a version is recorded, an image without that file refuses to start
(`VersionMissing`), and the update timer keeps restarting it. Undo a fork
migration with a new forward migration (1003, …), never by reverting the file
or rolling the image back. Rolling back past this catch-up means restoring the
database dump taken before it.

## Next fork migration

Number it with a 14-digit UTC timestamp, as upstream does since #10284. Never
edit an applied one, even its comments: sqlx checksums the file, and an image
whose 1002 differs from the recorded one refuses to start. Keep
`schema/tables/public/*.sql`, `scripts/maintenance/nip_rs_search_allowlist.sql`
(for search changes) and the migration test in
`crates/buzz-db/src/runtime/migration.rs` in step, as `docs/database.md` asks.
