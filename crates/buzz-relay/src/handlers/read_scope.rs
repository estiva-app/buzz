//! Who can read what, worked out in one place.
//!
//! Every answer the relay gives to a read asks [`ReadScope`]: a REQ (its
//! stored history and the scope its live subscription keeps), a COUNT,
//! `POST /query` and `POST /count`. It decides, for one reader and one
//! request:
//!
//! - which filters are refused outright ([`refusal`]): p-gated, agent-engram
//!   and author-only kinds;
//! - which channels the reader may read: the accessible-channel cache,
//!   narrowed by a channel-scoped sign-in, plus the named-only channels a
//!   filter adds by naming them, with every requested channel the cache does
//!   not grant confirmed uncached ([`ReadScope::resolve`]);
//! - the SQL each filter runs, scoped to those channels before `LIMIT`
//!   ([`ReadScope::read`]);
//! - whether a stored row may be handed over ([`ReadScope::admits`]);
//! - and from those, a filter's readable set as `(created_at, id)` pairs
//!   ([`ReadScope::readable`]) and its exact count ([`ReadScope::count`]).
//!
//! A new kind of answer uses these and cannot apply the rule differently.
//! Why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-copy-on-the-device-catches-up-with-nip-77.md

use std::borrow::Cow;
use std::collections::HashSet;

use buzz_core::filter::filters_match;
use buzz_core::kind::KIND_LL_CHANGE;
use buzz_core::tenant::CommunityId;
use buzz_core::StoredEvent;
use buzz_db::EventQuery;
use nostr::Filter;
use uuid::Uuid;

use super::req::{
    apply_channel_scope_to_query, apply_count_fallback_limit, author_only_filters_authorized,
    confirm_requested_channel_access, count_fallback_exceeded, engram_filters_authorized,
    event_visible_to_reader, extract_channel_ids_from_filters, filter_can_match_author_only_kinds,
    filter_can_match_result_gated_kinds, filter_can_match_shared_gated_kinds,
    filter_fully_pushable, filter_to_query_params, filters_are_nip43_membership_only,
    p_gated_filters_authorized, result_gated_count_safe_for_pushdown,
};
use super::system_channels::{
    filter_channel_scope, keep_repaired_named_only_channels_named,
    readable_named_only_channels_for_filters, NamedOnlyChannels,
};
use crate::state::AppState;
use crate::subscription::ReaderScope;

/// Why a request is refused before anything is read. Each surface words it
/// in its own established text (a CLOSED reason or an HTTP 403 body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadRefusal {
    /// A p-gated kind without `#p` set to the reader.
    PGated,
    /// An agent-engram read without `authors` or `#p` set to the reader.
    Engram,
    /// An author-only kind without `authors` set to the reader.
    AuthorOnly,
}

impl ReadRefusal {
    /// The words a socket read (a REQ, or a reconciliation) is refused with.
    pub(crate) fn socket_reason(self) -> &'static str {
        match self {
            Self::PGated => "restricted: p-gated events require #p matching your pubkey",
            Self::Engram => "restricted: agent-engram reads require authors=[self] or #p=[self]",
            Self::AuthorOnly => "restricted: author-only kinds require authors=[self]",
        }
    }
}

/// The filter-level gates every read applies before resolving any scope.
pub(crate) fn refusal(filters: &[Filter], reader_hex: &str) -> Option<ReadRefusal> {
    if !p_gated_filters_authorized(filters, reader_hex) {
        Some(ReadRefusal::PGated)
    } else if !engram_filters_authorized(filters, reader_hex) {
        Some(ReadRefusal::Engram)
    } else if !author_only_filters_authorized(filters, reader_hex) {
        Some(ReadRefusal::AuthorOnly)
    } else {
        None
    }
}

/// Which lookup failed while resolving a reader's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveStep {
    /// The accessible-channel cache.
    Accessible,
    /// The named-only channels a filter names.
    NamedOnly,
    /// The uncached confirmation of a requested channel.
    Confirm,
    /// Sorting a confirmed channel into named-only or implicit.
    Classify,
}

impl ResolveStep {
    /// The prefix the HTTP bridge has always put on this lookup's 500 body.
    pub(crate) fn http_label(self) -> &'static str {
        match self {
            Self::Accessible => "channel access lookup",
            Self::NamedOnly | Self::Classify => "named-only channel access lookup",
            Self::Confirm => "channel membership confirmation",
        }
    }
}

/// A failed scope lookup: which step, and the database error.
#[derive(Debug)]
pub(crate) struct ResolveError {
    pub(crate) step: ResolveStep,
    pub(crate) error: buzz_db::DbError,
}

/// One filter's stored read: the SQL it runs and the channels its rows must
/// come from.
#[derive(Debug, Clone)]
pub(crate) struct FilterRead {
    /// The query, scoped before `LIMIT`. Callers may add surface-specific
    /// paging (`before_id`, `offset`) or extension tags; never widen it.
    pub(crate) query: EventQuery,
    /// The one channel the filter names, if it names exactly one it may read.
    pub(crate) channel: Option<Uuid>,
    scope: Vec<Uuid>,
}

/// Metric labels for one surface's COUNT queries.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CountRoute {
    /// The exact SQL `COUNT` path.
    pub(crate) exact: &'static str,
    /// The bounded candidate read that is post-filtered in Rust.
    pub(crate) fallback: &'static str,
}

/// Why a readable set could not be given.
#[derive(Debug)]
pub(crate) enum ReadableError {
    /// The filter is refused outright, as a REQ with it would be.
    Refused(ReadRefusal),
    /// The set holds more than the caller's maximum, which it carries.
    TooBig(usize),
    /// The database failed.
    Db(buzz_db::DbError),
}

/// Why a COUNT could not be answered.
#[derive(Debug)]
pub(crate) enum CountError {
    /// A post-filtered count would inspect more candidates than allowed.
    TooBroad,
    /// The database failed.
    Db(buzz_db::DbError),
}

/// What one reader may read for one request.
#[derive(Debug, Clone)]
pub(crate) struct ReadScope {
    reader: Vec<u8>,
    reader_hex: String,
    token_channel_ids: Option<Vec<Uuid>>,
    accessible: Vec<Uuid>,
    named_only: NamedOnlyChannels,
    confirmed: Vec<(Uuid, bool)>,
}

impl ReadScope {
    /// Resolve `reader`'s channels for `filters`: the cached accessible set
    /// narrowed to `token_channel_ids`, the named-only channels the filters
    /// name, and every channel a filter's `#h` requests that the cache does
    /// not grant, confirmed uncached so a just-added member reads at once.
    pub(crate) async fn resolve(
        state: &AppState,
        community: CommunityId,
        reader: &[u8],
        token_channel_ids: Option<Vec<Uuid>>,
        filters: &[Filter],
    ) -> Result<Self, ResolveError> {
        let fail = |step| move |error| ResolveError { step, error };
        // A NIP-43 membership snapshot is stored globally: no channel to resolve.
        let mut accessible = if filters_are_nip43_membership_only(filters) {
            metrics::counter!("buzz_req_global_access_resolution_skips_total", "kind" => "13534")
                .increment(1);
            Vec::new()
        } else {
            state
                .get_accessible_channel_ids_cached(community, reader)
                .await
                .map_err(fail(ResolveStep::Accessible))?
        };
        if let Some(allowed) = token_channel_ids.as_deref() {
            accessible.retain(|channel_id| allowed.contains(channel_id));
        }
        let named_only = readable_named_only_channels_for_filters(
            state,
            community,
            reader,
            filters,
            &accessible,
            token_channel_ids.as_deref(),
        )
        .await
        .map_err(fail(ResolveStep::NamedOnly))?;
        let mut scope = Self::from_lookups(reader, token_channel_ids, accessible, named_only);
        scope.confirm_requested(state, community, filters).await?;
        Ok(scope)
    }

    fn from_lookups(
        reader: &[u8],
        token_channel_ids: Option<Vec<Uuid>>,
        accessible: Vec<Uuid>,
        named_only: NamedOnlyChannels,
    ) -> Self {
        Self {
            reader: reader.to_vec(),
            reader_hex: hex::encode(reader),
            token_channel_ids,
            accessible,
            named_only,
            confirmed: Vec::new(),
        }
    }

    /// A scope that reads `accessible` and no named-only channel, for tests
    /// of the per-filter read that need no database.
    #[cfg(test)]
    pub(crate) fn reading(reader: &[u8], accessible: Vec<Uuid>) -> Self {
        Self::from_lookups(reader, None, accessible, NamedOnlyChannels::default())
    }

    /// A scope whose cached lookups ran before the reader's memberships
    /// changed, so a test can drive [`Self::confirm_requested`] against them.
    #[cfg(test)]
    pub(crate) async fn with_cached_lookups(
        state: &AppState,
        community: CommunityId,
        reader: &[u8],
        accessible: Vec<Uuid>,
        named_only: NamedOnlyChannels,
        filters: &[Filter],
    ) -> Result<Self, ResolveError> {
        let mut scope = Self::from_lookups(reader, None, accessible, named_only);
        scope.confirm_requested(state, community, filters).await?;
        Ok(scope)
    }

    /// Confirm uncached every channel a filter's `#h` requests that the cached
    /// sets do not grant — a cache-negative may be a stale miss on a pod that
    /// has not yet seen a just-added member — and add each confirmed channel to
    /// the implicit or named-only set, by its type, for the rest of the request.
    async fn confirm_requested(
        &mut self,
        state: &AppState,
        community: CommunityId,
        filters: &[Filter],
    ) -> Result<(), ResolveError> {
        let fail = |step| move |error| ResolveError { step, error };
        let mut seen = HashSet::new();
        let requested: Vec<Uuid> = filters
            .iter()
            .filter_map(|filter| extract_channel_ids_from_filters(std::slice::from_ref(filter)))
            .flatten()
            .filter(|channel_id| seen.insert(*channel_id))
            .collect();
        let repaired_from = self.accessible.len();
        self.confirmed = confirm_requested_channel_access(
            state,
            community,
            &self.reader,
            &requested,
            self.token_channel_ids.as_deref(),
            &mut self.accessible,
            self.named_only.ids(),
        )
        .await
        .map_err(fail(ResolveStep::Confirm))?;
        keep_repaired_named_only_channels_named(
            state,
            community,
            &mut self.accessible,
            repaired_from,
            &mut self.named_only,
        )
        .await
        .map_err(fail(ResolveStep::Classify))
    }

    /// The channels the reader reads without naming them.
    pub(crate) fn accessible(&self) -> &[Uuid] {
        &self.accessible
    }

    /// The named-only channels the request's filters may add by naming them.
    pub(crate) fn named_only(&self) -> &NamedOnlyChannels {
        &self.named_only
    }

    /// Whether the sign-in reaches every channel the reader may read.
    pub(crate) fn unscoped_sign_in(&self) -> bool {
        self.token_channel_ids.is_none()
    }

    /// Each requested channel the cache did not grant, with the database's answer.
    pub(crate) fn confirmed(&self) -> &[(Uuid, bool)] {
        &self.confirmed
    }

    /// The channels one filter may read.
    pub(crate) fn filter_scope(&self, filter: &Filter) -> Cow<'_, [Uuid]> {
        filter_channel_scope(filter, &self.accessible, &self.named_only)
    }

    /// The requested channels, in order, that any filter of the request may read.
    pub(crate) fn authorized(&self, requested: &[Uuid]) -> Vec<Uuid> {
        let readable: HashSet<Uuid> = self
            .accessible
            .iter()
            .chain(self.named_only.ids())
            .copied()
            .collect();
        requested
            .iter()
            .copied()
            .filter(|channel_id| readable.contains(channel_id))
            .collect()
    }

    /// The scope a channel-less live subscription keeps, so a live event is
    /// checked against the scope its stored read used.
    pub(crate) fn live_scope(&self, filters: &[Filter]) -> ReaderScope {
        ReaderScope {
            token_channel_ids: self.token_channel_ids.clone(),
            named_only_per_filter: filters
                .iter()
                .map(|filter| filter_channel_scope(filter, &[], &self.named_only).into_owned())
                .collect(),
        }
    }

    /// The stored read for one filter, or `None` when it names only channels
    /// the reader may not read (it can match nothing).
    pub(crate) fn read(&self, filter: &Filter, community: CommunityId) -> Option<FilterRead> {
        let scope = self.filter_scope(filter).into_owned();
        let channel = match extract_channel_ids_from_filters(std::slice::from_ref(filter)) {
            Some(requested) => {
                let readable: HashSet<&Uuid> = scope.iter().collect();
                let authorized: Vec<Uuid> = requested
                    .iter()
                    .copied()
                    .filter(|channel_id| readable.contains(channel_id))
                    .collect();
                if authorized.is_empty() {
                    return None;
                }
                // One named channel is read by its own index; several are
                // narrowed to the readable ones below.
                (requested.len() == 1).then_some(authorized[0])
            }
            None => None,
        };
        let mut query = filter_to_query_params(filter, channel, community);
        apply_channel_scope_to_query(&mut query, filter, channel, &scope);
        // Pushed before ORDER/LIMIT, so a page of rows the reader may not see
        // cannot starve the rows they may.
        if filter_can_match_shared_gated_kinds(filter) {
            query.shared_gated_reader = Some(self.reader.clone());
        }
        query.read_state_viewer = Some(self.reader.clone());
        Some(FilterRead {
            query,
            channel,
            scope,
        })
    }

    /// Whether a stored row of `read` may be handed to the reader for `filter`.
    pub(crate) fn admits(&self, filter: &Filter, read: &FilterRead, stored: &StoredEvent) -> bool {
        filters_match(std::slice::from_ref(filter), stored)
            && stored
                .channel_id
                .is_none_or(|channel_id| read.scope.contains(&channel_id))
            && event_visible_to_reader(&stored.event, &self.reader)
    }

    /// The `(created_at, id)` of every event `filter` reads for this reader:
    /// what asking a REQ with it again would hand over if a REQ had no page,
    /// for a NIP-77 reconciliation. A refused filter is an error, never an
    /// empty set; a filter naming only teams the reader may not read is empty.
    ///
    /// The filter-level gates apply where a REQ applies them (not to a filter
    /// naming one team, whose rows are scoped to it). The filter's own `limit`
    /// is not read: the set is whole. It is read a page of the relay's page
    /// limit at a time, newest first, each page's rows put through
    /// [`Self::admits`] exactly as a REQ's are, and the next page taken after
    /// the last row the database returned by `(created_at, id)`, so two
    /// events in one second at a page's edge are neither repeated nor lost.
    /// Past `max` admitted rows it stops with [`ReadableError::TooBig`].
    pub(crate) async fn readable(
        &self,
        state: &AppState,
        filter: &Filter,
        community: CommunityId,
        max: usize,
    ) -> Result<Vec<(u64, nostr::EventId)>, ReadableError> {
        self.readable_as(state, filter, community, max, |stored| {
            (stored.event.created_at.as_secs(), stored.event.id)
        })
        .await
    }

    /// The changes among `ids` this reader may read, as `readable_as` with
    /// `{"kinds":[1851],"ids":ids}` would admit them: each one's
    /// `(created_at, id)`, with its tags when it sets `deleted` (else none).
    /// Read as rows, never rebuilt as events: a list's NIP-77 set needs no
    /// more of a change (§6.13). A change is none of the kinds an event-level
    /// gate reads (author-only, shared-gated, result-gated, read state), so
    /// its team is the whole rule; a read the team rule alone cannot settle
    /// goes through `readable_as`.
    pub(crate) async fn readable_changes(
        &self,
        state: &AppState,
        community: CommunityId,
        ids: &[nostr::EventId],
    ) -> Result<Vec<ReadableChange>, ReadableError> {
        let by_id = Filter::new()
            .kind(nostr::Kind::from(KIND_LL_CHANGE as u16))
            .ids(ids.iter().copied());
        let one = std::slice::from_ref(&by_id);
        if let Some(refused) = refusal(one, &self.reader_hex) {
            return Err(ReadableError::Refused(refused));
        }
        let Some(read) = self.read(&by_id, community) else {
            return Ok(Vec::new());
        };
        if !change_rows_settle(&by_id, &read) {
            return self
                .readable_as(state, &by_id, community, ids.len(), |stored| {
                    let tags: Vec<Vec<String>> = stored
                        .event
                        .tags
                        .iter()
                        .map(|t| t.as_slice().to_vec())
                        .collect();
                    (
                        (stored.event.created_at.as_secs(), stored.event.id),
                        deleted_tags(tags),
                    )
                })
                .await;
        }
        let raw: Vec<Vec<u8>> = ids.iter().map(|id| id.as_bytes().to_vec()).collect();
        let rows = state
            .db
            .change_rows(community, &raw)
            .await
            .map_err(ReadableError::Db)?;
        Ok(rows
            .into_iter()
            .filter(|row| change_in_scope(&read, row.channel_id))
            .filter_map(|row| {
                let id = nostr::EventId::from_slice(&row.id).ok()?;
                Some((
                    (row.created_at, id),
                    deleted_tags(row.deleted_tags.unwrap_or_default()),
                ))
            })
            .collect())
    }

    /// [`Self::readable`], keeping what `take` makes of each admitted event: a
    /// list's catch-up reads its first records' address and its changes'
    /// `deleted` value through the same rule, and keeps only those.
    pub(crate) async fn readable_as<T>(
        &self,
        state: &AppState,
        filter: &Filter,
        community: CommunityId,
        max: usize,
        take: impl Fn(&StoredEvent) -> T,
    ) -> Result<Vec<T>, ReadableError> {
        let one = std::slice::from_ref(filter);
        if super::req::extract_channel_id_from_filters(one).is_none() {
            if let Some(refused) = refusal(one, &self.reader_hex) {
                return Err(ReadableError::Refused(refused));
            }
        }
        let Some(mut read) = self.read(filter, community) else {
            return Ok(Vec::new());
        };
        let page = buzz_db::DEFAULT_MAX_PAGE_LIMIT;
        read.query.limit = Some(page);
        let mut set = Vec::new();
        // Rows `admits` turns away (someone else's author-only events) are
        // read too; bound them as well, or a mixed question walks them all.
        let mut scanned = 0usize;
        loop {
            let rows = state
                .db
                .query_events_routed("readable", &read.query)
                .await
                .map_err(ReadableError::Db)?;
            scanned += rows.len();
            if scanned > max.saturating_mul(2) {
                return Err(ReadableError::TooBig(max));
            }
            for stored in rows.iter().filter(|s| self.admits(filter, &read, s)) {
                if set.len() == max {
                    return Err(ReadableError::TooBig(max));
                }
                set.push(take(stored));
            }
            let Some(last) = rows.last().filter(|_| rows.len() as i64 == page) else {
                return Ok(set);
            };
            read.query.until =
                chrono::DateTime::from_timestamp(last.event.created_at.as_secs() as i64, 0);
            read.query.before_id = Some(last.event.id.as_bytes().to_vec());
        }
    }

    /// The exact number of events `read` may hand over for `filter`: one SQL
    /// `COUNT` when every constraint and gate is in SQL, otherwise a bounded
    /// candidate read checked row by row as [`Self::admits`] does.
    pub(crate) async fn count(
        &self,
        state: &AppState,
        filter: &Filter,
        read: &FilterRead,
        route: CountRoute,
    ) -> Result<u64, CountError> {
        let mut query = read.query.clone();
        if self.count_is_exact_in_sql(filter) {
            // COUNT needs no row limit.
            query.limit = None;
            return state
                .db
                .count_events_routed(route.exact, &query)
                .await
                .map(|n| n as u64)
                .map_err(CountError::Db);
        }
        apply_count_fallback_limit(&mut query);
        let candidates = state
            .db
            .query_events_routed_bounded(route.fallback, &query)
            .await
            .map_err(CountError::Db)?;
        if count_fallback_exceeded(candidates.len()) {
            metrics::counter!("buzz_count_fallback_rejections_total").increment(1);
            return Err(CountError::TooBroad);
        }
        Ok(candidates
            .iter()
            .filter(|stored| self.admits(filter, read, stored))
            .count() as u64)
    }

    /// Whether SQL alone gives the exact count: every constraint is pushed, and
    /// no gate that is checked per row (author-only, result-gated,
    /// shared-gated) can apply.
    fn count_is_exact_in_sql(&self, filter: &Filter) -> bool {
        let author_is_self = filter.authors.as_ref().is_some_and(|authors| {
            !authors.is_empty()
                && authors
                    .iter()
                    .all(|a| a.to_hex().eq_ignore_ascii_case(&self.reader_hex))
        });
        filter_fully_pushable(filter)
            && (!filter_can_match_author_only_kinds(filter) || author_is_self)
            && !(filter_can_match_result_gated_kinds(filter)
                && !result_gated_count_safe_for_pushdown(filter, &self.reader_hex))
            && !filter_can_match_shared_gated_kinds(filter)
    }
}

/// One change a list's NIP-77 set holds: its `(created_at, id)`, and its tags
/// when it sets `deleted` (empty otherwise), which is all `keep_listed` reads.
pub(crate) type ReadableChange = ((u64, nostr::EventId), Vec<Vec<String>>);

/// Whether a by-id read of changes is settled by each row's team alone: no
/// event-level gate can apply to its kind, and its scope is a team list in
/// SQL, which [`change_in_scope`] reads.
fn change_rows_settle(filter: &Filter, read: &FilterRead) -> bool {
    read.channel.is_none()
        && !read.query.global_only
        && read.query.shared_gated_reader.is_none()
        && !filter_can_match_author_only_kinds(filter)
        && !filter_can_match_result_gated_kinds(filter)
        && !filter_can_match_shared_gated_kinds(filter)
}

/// The row filter `read`'s SQL applies by team, then `admits`' own check.
fn change_in_scope(read: &FilterRead, channel_id: Option<Uuid>) -> bool {
    let in_sql = match (&read.query.channel_ids, channel_id) {
        (None, _) => true,
        (Some(_), None) => read.query.channel_ids_include_global,
        (Some(ids), Some(channel_id)) => ids.contains(&channel_id),
    };
    in_sql && channel_id.is_none_or(|channel_id| read.scope.contains(&channel_id))
}

/// A change's tags as a list's set keeps them: only when it sets `deleted`.
fn deleted_tags(tags: Vec<Vec<String>>) -> Vec<Vec<String>> {
    if buzz_core::fields::value_of(&tags, buzz_core::fields::DELETED_FIELD).is_some() {
        tags
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_of(
        channel_ids: Option<Vec<Uuid>>,
        include_global: bool,
        scope: Vec<Uuid>,
    ) -> FilterRead {
        let mut query = EventQuery::for_community(CommunityId::from_uuid(Uuid::nil()));
        query.channel_ids = channel_ids;
        query.channel_ids_include_global = include_global;
        FilterRead {
            query,
            channel: None,
            scope,
        }
    }

    /// A list's set keeps a change exactly where a by-id read of it would:
    /// in a team the reader reads, or in none when the read takes those.
    #[test]
    fn a_change_is_in_a_list_set_only_where_its_by_id_read_admits_it() {
        let (mine, theirs) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let read = read_of(Some(vec![mine]), true, vec![mine]);
        assert!(change_in_scope(&read, Some(mine)));
        assert!(
            !change_in_scope(&read, Some(theirs)),
            "a team the reader does not read"
        );
        assert!(
            change_in_scope(&read, None),
            "no team, and the read takes those"
        );
        let named = read_of(Some(vec![mine]), false, vec![mine]);
        assert!(
            !change_in_scope(&named, None),
            "no team, and the read does not take those"
        );
        let unscoped_sql = read_of(None, true, vec![mine]);
        assert!(
            !change_in_scope(&unscoped_sql, Some(theirs)),
            "admits' own team check still holds"
        );
    }

    /// Only a change that sets `deleted` keeps its tags, in either form.
    #[test]
    fn a_change_keeps_its_tags_only_when_it_sets_deleted() {
        let t = |rows: &[&[&str]]| -> Vec<Vec<String>> {
            rows.iter()
                .map(|r| r.iter().map(|s| (*s).to_owned()).collect())
                .collect()
        };
        let one = t(&[&["a", "x"], &["field", "deleted"], &["value", "true"]]);
        assert_eq!(deleted_tags(one.clone()), one);
        let several = t(&[
            &["a", "x"],
            &["set", "title", "T"],
            &["set", "deleted", "true"],
        ]);
        assert_eq!(deleted_tags(several.clone()), several);
        assert!(deleted_tags(t(&[&["a", "x"], &["field", "title"], &["value", "T"]])).is_empty());
    }
}
