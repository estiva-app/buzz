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
use std::sync::Arc;
use std::time::{Duration, Instant};

use buzz_auth::Scope;
use dashmap::DashMap;
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::Filter;
use tracing::{warn, Instrument};
use uuid::Uuid;

use super::read_scope::{ReadScope, ReadableError};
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
/// A reconciliation the client has not answered for this long is closed.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest message the relay sends in one round, before hex encoding.
const FRAME_SIZE_LIMIT: u64 = 256 * 1024;

type Reconciler = Negentropy<'static, NegentropyStorageVector>;

enum Stage {
    /// The set is being read; the client waits for the first `NEG-MSG`.
    Building,
    Ready(Box<Reconciler>),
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

/// Every connection's open reconciliations, released when it closes.
#[derive(Default)]
pub(crate) struct Reconciliations {
    by_conn: DashMap<Uuid, ConnectionReconciliations>,
}

impl Reconciliations {
    /// Drops every reconciliation `conn_id` holds open.
    pub(crate) fn release(&self, conn_id: Uuid) {
        self.by_conn.remove(&conn_id);
    }

    /// Forgets `sub_id` on `conn_id`, whichever generation it is.
    fn close(&self, conn_id: Uuid, sub_id: &str) {
        if let Some(mut conn) = self.by_conn.get_mut(&conn_id) {
            conn.open.remove(sub_id);
        }
    }

    /// Forgets `sub_id` only if it is still `generation`.
    fn close_generation(&self, conn_id: Uuid, sub_id: &str, generation: u64) {
        if let Some(mut conn) = self.by_conn.get_mut(&conn_id) {
            if conn
                .open
                .get(sub_id)
                .is_some_and(|o| o.generation == generation)
            {
                conn.open.remove(sub_id);
            }
        }
    }

    /// Runs `f` on `sub_id` if it is still `generation`.
    fn with_generation<R>(
        &self,
        conn_id: Uuid,
        sub_id: &str,
        generation: u64,
        f: impl FnOnce(&mut Open) -> R,
    ) -> Option<R> {
        let mut conn = self.by_conn.get_mut(&conn_id)?;
        conn.open
            .get_mut(sub_id)
            .filter(|o| o.generation == generation)
            .map(f)
    }

    #[cfg(test)]
    pub(crate) fn open_count(&self, conn_id: Uuid) -> usize {
        self.by_conn.get(&conn_id).map_or(0, |c| c.open.len())
    }
}

/// `NEG-OPEN`: register the reconciliation, then read its set off the frame
/// loop. An open one of the same id is closed first (NIP-77).
pub(crate) fn open(
    sub_id: String,
    filter: Filter,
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
    let generation = {
        let mut held = state
            .reconciliations
            .by_conn
            .entry(conn.conn_id)
            .or_default();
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
                    stage: Stage::Building,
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
            let built = build(&filter, &message, &pubkey, ctx.channel_ids, &conn, &state).await;
            drop(permit);
            match built {
                Ok((reconciler, reply)) => {
                    let installed = state.reconciliations.with_generation(
                        conn.conn_id,
                        &sub_id,
                        generation,
                        |open| {
                            open.stage = Stage::Ready(Box::new(reconciler));
                            open.rounds = 1;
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

impl From<&str> for Refused {
    fn from(reason: &str) -> Self {
        Self::Reason(reason.to_string())
    }
}

/// Reads the filter's readable set, as a REQ with it would, and answers the
/// client's initial message from it.
async fn build(
    filter: &Filter,
    message: &[u8],
    pubkey: &[u8],
    token_channel_ids: Option<Vec<Uuid>>,
    conn: &ConnectionState,
    state: &AppState,
) -> Result<(Reconciler, Vec<u8>), Refused> {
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
    let set = scope
        .readable(state, filter, community, MAX_SET_SIZE)
        .await
        .map_err(|e| match e {
            ReadableError::Refused(refused) => Refused::from(refused.socket_reason()),
            ReadableError::TooBig(max) => Refused::TooBig(max),
            ReadableError::Db(e) => Refused::from(super::req::db_read_closed_reason(&e)),
        })?;
    metrics::histogram!("buzz_neg_set_size").record(set.len() as f64);
    answer_initial(set, message).map_err(|e| Refused::Reason(format!("invalid: {e}")))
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
    let answer = {
        let Some(mut held) = state.reconciliations.by_conn.get_mut(&conn.conn_id) else {
            conn.send(RelayMessage::neg_err(
                sub_id,
                "closed: no such reconciliation",
            ));
            return;
        };
        let answer = match held.open.get_mut(sub_id) {
            None => Err("closed: no such reconciliation".to_string()),
            Some(Open {
                stage: Stage::Building,
                ..
            }) => Err("invalid: wait for the relay's first NEG-MSG".to_string()),
            Some(Open { rounds, .. }) if *rounds >= MAX_ROUNDS => Err(format!(
                "closed: a reconciliation takes at most {MAX_ROUNDS} rounds"
            )),
            Some(Open {
                stage: Stage::Ready(reconciler),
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
    };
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
