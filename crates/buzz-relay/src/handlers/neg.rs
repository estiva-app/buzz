//! NIP-77 set reconciliation: a copy learns what it is missing and what is gone.
//!
//! A `NEG-OPEN` names one filter. The relay builds that filter's whole
//! readable set once, through [`ReadScope`] — exactly what asking the same
//! question again would hand this sign-in — and every `NEG-MSG` is answered
//! from that copy, never from a fresh read. So a reconciliation never counts
//! or names an event its reader could not read when it opened, and an id the
//! client holds that it may not read is simply one the relay lacks, like an id
//! that does not exist. The events themselves are then fetched by a REQ,
//! which checks again.
//!
//! Every refusal is a `NEG-ERR` on the reconciliation's own id, whose ids are
//! not REQ's. Who can read is refused in a REQ's words.
//!
//! Why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-copy-on-the-device-catches-up-with-nip-77.md

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use buzz_auth::Scope;
use dashmap::DashMap;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::Filter;
use tokio_util::sync::DropGuard;
use tracing::{warn, Instrument};
use uuid::Uuid;

use buzz_db::fields::ListedRoot;

use super::read_scope::{ReadScope, ReadableError};
use crate::api::bridge::fields;
use crate::connection::{AuthState, ConnectionState};
use crate::protocol::RelayMessage;
use crate::state::AppState;

/// The most events one reconciliation compares. Past it the relay answers
/// `blocked:` with this number, and a client splits the question by time.
pub(crate) const MAX_SET_SIZE: usize = 100_000;
/// Reconciliations one connection may hold open at once.
pub(crate) const MAX_OPEN_PER_CONNECTION: usize = 8;
/// Rounds one reconciliation may take. Only its opening counts against the
/// allowance, so its rounds are bounded here.
pub(crate) const MAX_ROUNDS: u32 = 100;
/// Ids every open reconciliation on this server holds together (about 40
/// bytes each, so ~400 MB). Past it a new one is `rate-limited:`, so many
/// sockets holding big sets cannot exhaust memory.
pub(crate) const MAX_HELD_IDS: usize = 10_000_000;
/// A reconciliation the client has not answered for this long is closed.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest message the relay sends in one round, before hex encoding.
const FRAME_SIZE_LIMIT: u64 = 256 * 1024;

type Reconciler = Negentropy<'static, NegentropyStorageVector>;

enum Stage {
    /// The set is being read; the client waits for the first `NEG-MSG`.
    /// Dropping it (a close, a refusal, a reopen of the id, the connection
    /// closing) stops the read, so an abandoned one holds no request slot.
    Building { _stop: DropGuard },
    /// The set, with its share of [`MAX_HELD_IDS`], given back when dropped.
    Ready {
        reconciler: Box<Reconciler>,
        _held: Held,
    },
}

/// A set's share of [`MAX_HELD_IDS`]. Dropping it gives the share back, so
/// every way a reconciliation ends (close, refusal, idle, replacement, the
/// connection closing) releases it.
struct Held {
    ids: usize,
    total: Arc<AtomicUsize>,
}

impl Held {
    /// Takes `ids` from the budget, or `None` if that would pass it.
    fn take(total: &Arc<AtomicUsize>, ids: usize) -> Option<Self> {
        total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(ids).filter(|&n| n <= MAX_HELD_IDS)
            })
            .ok()
            .map(|_| Self {
                ids,
                total: Arc::clone(total),
            })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.total.fetch_sub(self.ids, Ordering::AcqRel);
    }
}

struct Open {
    /// Fences a finished build against a reconciliation closed or reopened
    /// under the same id while it read.
    generation: u64,
    stage: Stage,
    rounds: u32,
    last_active: Instant,
}

#[derive(Default)]
struct ConnectionReconciliations {
    next_generation: u64,
    open: HashMap<String, Open>,
}

type ConnHeld = Arc<Mutex<ConnectionReconciliations>>;

/// Every connection's open reconciliations, released when it closes. Each
/// connection's sit behind their own lock, so a round computed on one never
/// holds up another connection's.
#[derive(Default)]
pub(crate) struct Reconciliations {
    by_conn: DashMap<Uuid, ConnHeld>,
    held_ids: Arc<AtomicUsize>,
}

impl Reconciliations {
    /// Drops every reconciliation `conn_id` holds open.
    pub(crate) fn release(&self, conn_id: Uuid) {
        self.by_conn.remove(&conn_id);
    }

    /// `conn_id`'s reconciliations, if it holds any; the map's own lock is
    /// held only to clone them out.
    fn of(&self, conn_id: Uuid) -> Option<ConnHeld> {
        self.by_conn.get(&conn_id).map(|c| Arc::clone(&c))
    }

    /// Runs `f` on `conn_id`'s reconciliations, if it holds any.
    fn with_conn<R>(
        &self,
        conn_id: Uuid,
        f: impl FnOnce(&mut ConnectionReconciliations) -> R,
    ) -> Option<R> {
        let held = self.of(conn_id)?;
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&mut held))
    }

    /// Forgets `sub_id` on `conn_id`, whichever generation it is.
    fn close(&self, conn_id: Uuid, sub_id: &str) {
        self.with_conn(conn_id, |c| c.open.remove(sub_id));
    }

    /// Forgets `sub_id` only if it is still `generation`.
    fn close_generation(&self, conn_id: Uuid, sub_id: &str, generation: u64) {
        self.with_conn(conn_id, |c| {
            if c.open
                .get(sub_id)
                .is_some_and(|o| o.generation == generation)
            {
                c.open.remove(sub_id);
            }
        });
    }

    /// Runs `f` on `sub_id` if it is still `generation`.
    fn with_generation<R>(
        &self,
        conn_id: Uuid,
        sub_id: &str,
        generation: u64,
        f: impl FnOnce(&mut Open) -> R,
    ) -> Option<R> {
        self.with_conn(conn_id, |c| {
            c.open
                .get_mut(sub_id)
                .filter(|o| o.generation == generation)
                .map(f)
        })
        .flatten()
    }

    #[cfg(test)]
    pub(crate) fn open_count(&self, conn_id: Uuid) -> usize {
        self.with_conn(conn_id, |c| c.open.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn held_ids(&self) -> usize {
        self.held_ids.load(Ordering::Acquire)
    }
}

/// `NEG-OPEN`: register the reconciliation, then read its set off the frame
/// loop. An open one of the same id is closed first (NIP-77).
pub(crate) fn open(
    sub_id: String,
    filter: Filter,
    list: bool,
    message: Vec<u8>,
    conn: Arc<ConnectionState>,
    state: Arc<AppState>,
) {
    let ctx = match conn.auth_state_snapshot() {
        AuthState::Authenticated(ctx) => ctx,
        _ => {
            state.reconciliations.close(conn.conn_id, &sub_id);
            conn.send(RelayMessage::neg_err(
                &sub_id,
                "auth-required: not authenticated",
            ));
            return;
        }
    };
    if !ctx.scopes.is_empty() && !ctx.scopes.contains(&Scope::MessagesRead) {
        state.reconciliations.close(conn.conn_id, &sub_id);
        conn.send(RelayMessage::neg_err(
            &sub_id,
            "restricted: insufficient scope",
        ));
        return;
    }
    let stop = conn.cancel.child_token();
    let generation = {
        let held = Arc::clone(
            &state
                .reconciliations
                .by_conn
                .entry(conn.conn_id)
                .or_default(),
        );
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        held.open.remove(&sub_id);
        if held.open.len() >= MAX_OPEN_PER_CONNECTION {
            None
        } else {
            held.next_generation += 1;
            let generation = held.next_generation;
            held.open.insert(
                sub_id.clone(),
                Open {
                    generation,
                    stage: Stage::Building {
                        _stop: stop.clone().drop_guard(),
                    },
                    rounds: 0,
                    last_active: Instant::now(),
                },
            );
            Some(generation)
        }
    };
    let Some(generation) = generation else {
        conn.send(RelayMessage::neg_err(
            &sub_id,
            &format!(
                "rate-limited: at most {MAX_OPEN_PER_CONNECTION} reconciliations open at once"
            ),
        ));
        return;
    };
    let Ok(permit) = state.handler_semaphore.clone().try_acquire_owned() else {
        state
            .reconciliations
            .close_generation(conn.conn_id, &sub_id, generation);
        conn.send(RelayMessage::neg_err(
            &sub_id,
            "rate-limited: too many concurrent requests",
        ));
        return;
    };
    let span = tracing::info_span!("ws.neg_open", conn_id = %conn.conn_id, sub_id = %sub_id);
    tokio::spawn(
        async move {
            let pubkey = ctx.pubkey.to_bytes().to_vec();
            // Stops reading, and gives the slot back, once nobody waits for
            // it: closed, reopened, the socket gone or its sign-in expired.
            let built = tokio::select! {
                () = stop.cancelled() => return,
                () = conn.nip_fi_gate.cancelled() => return,
                built = build(&filter, list, &message, &pubkey, ctx.channel_ids, &conn, &state) => built,
            };
            drop(permit);
            match built {
                Ok((reconciler, reply, size)) => {
                    let Some(held) = Held::take(&state.reconciliations.held_ids, size) else {
                        state
                            .reconciliations
                            .close_generation(conn.conn_id, &sub_id, generation);
                        conn.send(RelayMessage::neg_err(
                            &sub_id,
                            "rate-limited: the relay is comparing too much at once; ask again shortly",
                        ));
                        return;
                    };
                    let installed = state.reconciliations.with_generation(
                        conn.conn_id,
                        &sub_id,
                        generation,
                        |open| {
                            open.stage = Stage::Ready {
                                reconciler: Box::new(reconciler),
                                _held: held,
                            };
                            open.last_active = Instant::now();
                        },
                    );
                    if installed.is_some() {
                        conn.send(RelayMessage::neg_msg(&sub_id, &reply));
                        close_when_idle(sub_id, generation, conn, state);
                    }
                }
                Err(refused) => {
                    state
                        .reconciliations
                        .close_generation(conn.conn_id, &sub_id, generation);
                    conn.send(refused.render(&sub_id));
                }
            }
        }
        .instrument(span),
    );
}

/// Why a `NEG-OPEN` was refused once its set was being read.
enum Refused {
    Reason(String),
    TooBig(usize),
}

impl Refused {
    fn render(&self, sub_id: &str) -> String {
        match self {
            Self::Reason(reason) => RelayMessage::neg_err(sub_id, reason),
            Self::TooBig(max) => RelayMessage::neg_err_too_big(sub_id, *max),
        }
    }
}

impl Refused {
    fn from_readable(e: ReadableError) -> Self {
        match e {
            ReadableError::Refused(refused) => Self::from(refused.socket_reason()),
            ReadableError::TooBig(max) => Self::TooBig(max),
            ReadableError::Db(e) => Self::from(super::req::db_read_closed_reason(&e)),
        }
    }
}

/// A list read's set (SPEC §6.13): each first record `filter` picks that is
/// not deleted, and each of its fields' current changes but the text, the
/// way `/query`'s list read keeps them ([`fields::keep_listed`]). Both the
/// first records and the changes are read through this socket's own
/// [`ReadScope`], so a team-scoped sign-in counts nothing outside its teams.
/// `since` and `until` pick first records; a change goes with its file.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-file-list-catches-up-with-nip-77-too.md
async fn list_set(
    scope: &ReadScope,
    state: &AppState,
    filter: &Filter,
    community: buzz_core::tenant::CommunityId,
) -> Result<Vec<(u64, nostr::EventId)>, Refused> {
    // Only what the set needs is kept: each first record's time, id and
    // address, never the whole event.
    let roots = scope
        .readable_as(state, filter, community, MAX_SET_SIZE, |stored| {
            let event = &stored.event;
            let listed = fields::listed_from(
                u32::from(event.kind.as_u16()),
                &event.pubkey.to_hex(),
                &event.id.to_hex(),
                event.created_at.as_secs() as i64,
                &tags_of(event),
            );
            ((event.created_at.as_secs(), event.id), listed)
        })
        .await
        .map_err(Refused::from_readable)?;
    let listed: Vec<((u64, nostr::EventId), ListedRoot)> = roots
        .into_iter()
        .filter_map(|(row, listed)| Some((row, listed?)))
        .collect();
    let picked: Vec<ListedRoot> = listed.iter().map(|(_, l)| l.clone()).collect();
    // Asked a page of files at a time, so no one question over a whole
    // workspace holds a database connection for long.
    let mut newest = HashMap::with_capacity(picked.len());
    for page in picked.chunks(LIST_FILES_PER_READ) {
        newest.extend(
            state
                .db
                .newest_changes(
                    community,
                    page,
                    state.field_heads_ready.load(Ordering::Acquire),
                )
                .await
                .map_err(|e| Refused::from(super::req::db_read_closed_reason(&e)))?,
        );
    }
    // Refused before the changes are read: a list past the cap would otherwise
    // hold every change whole only to answer `blocked:`.
    let at_most = listed.len() + newest.values().map(|n| n.ids.len()).sum::<usize>();
    if at_most > MAX_SET_SIZE {
        return Err(Refused::TooBig(MAX_SET_SIZE));
    }
    let mut wanted: Vec<nostr::EventId> = newest
        .values()
        .flat_map(|n| n.ids.iter())
        .filter_map(|id| nostr::EventId::from_hex(id).ok())
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    // Each change the reader may read: its time and id, and its tags only
    // when it sets `deleted`, which is all `keep_listed` reads of it.
    let mut changes: HashMap<String, (SetRow, Vec<Vec<String>>)> =
        HashMap::with_capacity(wanted.len());
    for chunk in wanted.chunks(fields::CATCH_UP_IDS_PER_READ) {
        let by_id = Filter::new()
            .kind(nostr::Kind::from(buzz_core::kind::KIND_LL_CHANGE as u16))
            .ids(chunk.iter().copied());
        for (row, tags) in scope
            .readable_as(state, &by_id, community, chunk.len(), |stored| {
                let event = &stored.event;
                let tags = tags_of(event);
                let sets_deleted =
                    buzz_core::fields::value_of(&tags, buzz_core::fields::DELETED_FIELD).is_some();
                (
                    (event.created_at.as_secs(), event.id),
                    if sets_deleted { tags } else { Vec::new() },
                )
            })
            .await
            .map_err(Refused::from_readable)?
        {
            changes.insert(row.1.to_hex(), (row, tags));
        }
    }
    let (roots, kept_changes) =
        fields::keep_listed(listed, &newest, &changes, |(_, tags)| tags.clone());
    let set: Vec<(u64, nostr::EventId)> = roots
        .into_iter()
        .map(|(row, _)| row)
        .chain(kept_changes.into_iter().map(|(row, _)| *row))
        .collect();
    if set.len() > MAX_SET_SIZE {
        return Err(Refused::TooBig(MAX_SET_SIZE));
    }
    Ok(set)
}

/// One event of a reconciled set: its `created_at` and id.
type SetRow = (u64, nostr::EventId);

/// Files whose current changes one database question asks for: `/query`'s
/// list read page, so a catch-up's questions are no larger than its.
const LIST_FILES_PER_READ: usize = 1_000;

fn tags_of(event: &nostr::Event) -> Vec<Vec<String>> {
    event.tags.iter().map(|t| t.as_slice().to_vec()).collect()
}

impl From<&str> for Refused {
    fn from(reason: &str) -> Self {
        Self::Reason(reason.to_string())
    }
}

/// Reads the filter's readable set, as a REQ with it would, and answers the
/// client's initial message from it.
async fn build(
    filter: &Filter,
    list: bool,
    message: &[u8],
    pubkey: &[u8],
    token_channel_ids: Option<Vec<Uuid>>,
    conn: &ConnectionState,
    state: &AppState,
) -> Result<(Reconciler, Vec<u8>, usize), Refused> {
    let community = conn.tenant.community();
    let filters = std::slice::from_ref(filter);
    let requested = super::req::extract_channel_ids_from_filters_limited(filters)
        .map_err(|()| Refused::from("restricted: too many explicit channels"))?;
    let scope = ReadScope::resolve(state, community, pubkey, token_channel_ids, filters)
        .await
        .map_err(|e| {
            warn!(conn_id = %conn.conn_id, step = ?e.step, "reconciliation: read scope: {}", e.error);
            Refused::from(super::req::db_error_closed_reason(&e.error))
        })?;
    // A filter naming only teams the reader may not read — or that do not
    // exist — is refused in a REQ's words, never answered with an empty set.
    if requested.is_some_and(|ids| scope.authorized(&ids).is_empty()) {
        return Err(Refused::from("restricted: not a channel member"));
    }
    let _permit =
        conn.nip_fi_gate
            .acquire_effect()
            .await
            .map_err(|crate::nip_fi_gate::SessionExpired| {
                Refused::from("restricted: authorization denied")
            })?;
    let set = if list {
        list_set(&scope, state, filter, community).await?
    } else {
        scope
            .readable(state, filter, community, MAX_SET_SIZE)
            .await
            .map_err(Refused::from_readable)?
    };
    let size = set.len();
    metrics::histogram!("buzz_neg_set_size").record(size as f64);
    let (reconciler, reply) =
        answer_initial(set, message).map_err(|e| Refused::Reason(format!("invalid: {e}")))?;
    Ok((reconciler, reply, size))
}

/// Seals `set` and answers the client's initial message from it.
fn answer_initial(
    set: Vec<(u64, nostr::EventId)>,
    message: &[u8],
) -> Result<(Reconciler, Vec<u8>), negentropy::Error> {
    let mut storage = NegentropyStorageVector::with_capacity(set.len());
    for (created_at, id) in set {
        storage.insert(created_at, Id::from_byte_array(id.to_bytes()))?;
    }
    storage.seal()?;
    let mut reconciler = Negentropy::owned(storage, FRAME_SIZE_LIMIT)?;
    let reply = reconciler.reconcile(message)?;
    Ok((reconciler, reply))
}

/// `NEG-MSG`: the client's next round, answered from the set built at open.
pub(crate) fn round(sub_id: &str, message: &[u8], conn: &ConnectionState, state: &AppState) {
    let answer = state.reconciliations.with_conn(conn.conn_id, |held| {
        let answer = match held.open.get_mut(sub_id) {
            None => Err("closed: no such reconciliation".to_string()),
            Some(Open {
                stage: Stage::Building { .. },
                ..
            }) => Err("invalid: wait for the relay's first NEG-MSG".to_string()),
            Some(Open { rounds, .. }) if *rounds >= MAX_ROUNDS => Err(format!(
                "closed: a reconciliation takes at most {MAX_ROUNDS} rounds"
            )),
            Some(Open {
                stage: Stage::Ready { reconciler, .. },
                rounds,
                last_active,
                ..
            }) => {
                *rounds += 1;
                *last_active = Instant::now();
                reconciler
                    .reconcile(message)
                    .map_err(|e| format!("invalid: {e}"))
            }
        };
        if answer.is_err() {
            held.open.remove(sub_id);
        }
        answer
    });
    let answer = answer.unwrap_or_else(|| Err("closed: no such reconciliation".to_string()));
    conn.send(match answer {
        Ok(reply) => RelayMessage::neg_msg(sub_id, &reply),
        Err(reason) => RelayMessage::neg_err(sub_id, &reason),
    });
}

/// `NEG-CLOSE`: the client is done; nothing is sent back.
pub(crate) fn close(sub_id: &str, conn: &ConnectionState, state: &AppState) {
    state.reconciliations.close(conn.conn_id, sub_id);
}

/// Closes the reconciliation with `closed:` once the client has not answered
/// for [`IDLE_TIMEOUT`]; ends when it is closed otherwise or the connection is.
fn close_when_idle(
    sub_id: String,
    generation: u64,
    conn: Arc<ConnectionState>,
    state: Arc<AppState>,
) {
    tokio::spawn(async move {
        loop {
            let Some(last_active) =
                state
                    .reconciliations
                    .with_generation(conn.conn_id, &sub_id, generation, |o| o.last_active)
            else {
                return;
            };
            let due = last_active + IDLE_TIMEOUT;
            if Instant::now() >= due {
                state
                    .reconciliations
                    .close_generation(conn.conn_id, &sub_id, generation);
                conn.send(RelayMessage::neg_err(
                    &sub_id,
                    "closed: no message for 30 seconds",
                ));
                return;
            }
            tokio::select! {
                () = conn.cancel.cancelled() => return,
                () = tokio::time::sleep_until(due.into()) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::sync::CancellationToken;

    /// A build that finishes after its id was reopened finds a newer
    /// generation and installs nothing. Mutation: drop the generation check
    /// in `with_generation` → RED.
    #[test]
    fn a_stale_build_cannot_touch_a_reopened_reconciliation() {
        let reconciliations = Reconciliations::default();
        let conn_id = Uuid::new_v4();
        let mut held = ConnectionReconciliations::default();
        held.open.insert(
            "x".into(),
            Open {
                generation: 2,
                stage: Stage::Building {
                    _stop: CancellationToken::new().drop_guard(),
                },
                rounds: 0,
                last_active: Instant::now(),
            },
        );
        reconciliations
            .by_conn
            .insert(conn_id, Arc::new(Mutex::new(held)));
        assert_eq!(
            reconciliations.with_generation(conn_id, "x", 1, |_| ()),
            None
        );
        assert_eq!(
            reconciliations.with_generation(conn_id, "x", 2, |_| ()),
            Some(())
        );
        reconciliations.close_generation(conn_id, "x", 1);
        assert_eq!(
            reconciliations.open_count(conn_id),
            1,
            "a stale close keeps it"
        );
    }
}
