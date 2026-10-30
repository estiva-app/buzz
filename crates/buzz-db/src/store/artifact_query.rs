//! Permission-scoped NIP-AR queries. Predicates precede pagination and counts.
use crate::{Db, Result};
use buzz_core::{
    artifact::{ArtifactQuery, ArtifactView},
    CommunityId, StoredEvent,
};
use sqlx::{Postgres, QueryBuilder, Row};

/// Estiva: the SQL of a person's typed search, written by `buzz-search`, which
/// owns the SPEC §5.2 matching rule, for this query to place.
pub trait SearchSql: Sync {
    /// Push the tsquery the typed words make.
    fn push_tsquery(&self, qb: &mut QueryBuilder<Postgres>);
    /// Push an integer: how many typed words are whole words of `column`.
    fn push_whole_words(&self, qb: &mut QueryBuilder<Postgres>, column: &str);
}

/// Which field of a current save holds every typed word, best first.
pub const MATCH_FIELDS: [&str; 5] = ["title", "summary", "key", "several", "text"];

/// Why a search hit is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    /// The best of [`MATCH_FIELDS`]: the first field that holds every typed
    /// word, or `several` when they are spread over more than one.
    pub field: &'static str,
    /// The words around the match in the text, when the title, summary and
    /// key do not hold it alone.
    pub words: Option<String>,
}

/// One row of an artifact query.
#[derive(Debug)]
pub struct ArtifactRow {
    /// The stored revision.
    pub event: StoredEvent,
    /// Present on a search's rows.
    pub matched: Option<SearchMatch>,
}

/// Words around a match: one fragment of up to 16 words, unmarked.
const HEADLINE_OPTIONS: &str = "MaxFragments=1, MaxWords=16, MinWords=6, ShortWord=0, StartSel=\"\", StopSel=\"\", FragmentDelimiter=\" … \"";

impl Db {
    /// Execute a bounded query against current artifacts or revision history.
    /// Permission is resolved in the query snapshot. A query with `search`
    /// needs `words`, its SQL; without it, a search matches nothing.
    pub async fn query_artifacts(
        &self,
        community: CommunityId,
        reader: &[u8],
        query: &ArtifactQuery,
        words: Option<&dyn SearchSql>,
        count: bool,
    ) -> Result<(Vec<ArtifactRow>, i64)> {
        let words = match (&query.search, words) {
            (None, _) => None,
            (Some(_), Some(words)) => Some(words),
            (Some(_), None) => return Ok((vec![], 0)),
        };
        // Read-only: a plain writer-pool snapshot transaction, labeled as the
        // history read it is, so it neither takes community admission nor
        // counts as an event write.
        let connection = crate::observability::acquire_writer(
            &self.pool,
            crate::observability::WriterOperation::SubscriptionHistory,
        )
        .await?;
        let mut tx = sqlx::Transaction::begin(connection, None).await?;
        sqlx::query("SET LOCAL statement_timeout='2s'")
            .execute(&mut *tx)
            .await?;
        // Estiva: a search page is ranked inside, and only its own rows get
        // the words around their match, outside.
        let mut qb = QueryBuilder::<Postgres>::new("");
        if words.is_some() && !count {
            qb.push("SELECT hits.*, CASE WHEN match_tier >= 3 THEN ts_headline('simple', search_text, search_query, ")
                .push_bind(HEADLINE_OPTIONS)
                .push(") END AS match_words FROM (");
        }
        // Estiva: a list without text never reads the text either; the caller
        // leaves the empty `content` (and the `sig` it no longer matches) out.
        qb.push(if count {
            "SELECT count(*) AS count"
        } else if query.omit_content {
            "SELECT e.id,e.pubkey,e.created_at,e.kind,e.tags,''::text AS content,e.sig,e.received_at,e.channel_id"
        } else {
            "SELECT e.id,e.pubkey,e.created_at,e.kind,e.tags,e.content,e.sig,e.received_at,e.channel_id"
        });
        if let (Some(words), false) = (words, count) {
            qb.push(",a.search_text,sq.query AS search_query,ts_rank_cd(a.search_tsv,sq.query) AS match_rank,");
            words.push_whole_words(&mut qb, "a.search_tsv");
            qb.push(" AS match_whole_words,CASE");
            for (tier, weight) in ["a", "b", "c"].iter().enumerate() {
                qb.push(format!(
                    " WHEN ts_filter(a.search_tsv,'{{{weight}}}') @@ sq.query THEN {tier}"
                ));
            }
            qb.push(" WHEN NOT ts_filter(a.search_tsv,'{d}') @@ sq.query THEN 3 ELSE 4 END AS match_tier");
        }
        qb.push(" FROM events e ");
        if query.view == ArtifactView::Current {
            qb.push("JOIN artifact_heads a ON a.community_id=e.community_id AND a.event_id=e.id AND NOT a.deleted ");
        }
        if let Some(words) = words {
            qb.push("CROSS JOIN LATERAL (SELECT ");
            words.push_tsquery(&mut qb);
            qb.push(" AS query) sq ");
        }
        // A system channel, or an unlisted open channel the reader is not a
        // member of, is read only by a query whose `#h` names it (NIP-CL);
        // malformed `#h` values name no channel.
        let named_channels: Vec<uuid::Uuid> = query
            .tags
            .iter()
            .filter(|(name, _)| name == "h")
            .flat_map(|(_, values)| values.iter().filter_map(|value| value.parse().ok()))
            .collect();
        // The explicit kind lets the community/kind index exclude chat before
        // the join, even for an unfiltered current-state page.
        qb.push("WHERE e.community_id=").push_bind(community.as_uuid()).push(" AND e.kind=45010 AND e.deleted_at IS NULL AND EXISTS (SELECT 1 FROM channels c WHERE c.community_id=e.community_id AND c.id=e.channel_id AND c.deleted_at IS NULL AND (")
            .push(crate::store::channel::legacy_channel_type_sql("c.channel_type"))
            .push(" OR c.id=ANY(")
            .push_bind(named_channels.clone())
            .push(")) AND ((c.visibility='open' AND (NOT c.unlisted OR c.id=ANY(")
            .push_bind(named_channels)
            .push("))) OR EXISTS (SELECT 1 FROM channel_members m WHERE m.community_id=c.community_id AND m.channel_id=c.id AND m.pubkey=")
            .push_bind(reader.to_vec()).push(" AND m.removed_at IS NULL)))");
        if words.is_some() {
            qb.push(" AND a.search_tsv @@ sq.query");
        }
        for (name, values) in &query.tags {
            // GIN-usable necessary prefilter; retain the positional recheck
            // because JSON array containment alone also matches swapped values.
            qb.push(" AND (");
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    qb.push(" OR ");
                }
                qb.push("e.tags @> ")
                    .push_bind(serde_json::json!([[name, value]]));
            }
            qb.push(")");
            qb.push(" AND EXISTS (SELECT 1 FROM jsonb_array_elements(e.tags) tag WHERE tag->>0=")
                .push_bind(name)
                .push(" AND tag->>1=ANY(")
                .push_bind(values)
                .push("))");
        }
        if count {
            let n: i64 = qb.build_query_scalar().fetch_one(&mut *tx).await?;
            tx.commit().await?;
            return Ok((vec![], n));
        }
        // Estiva: a search answers best first (SPEC §5.2): the field that holds
        // the words, then how many are whole words, then how closely.
        let order = if words.is_some() {
            " ORDER BY match_tier,match_whole_words DESC,match_rank DESC,received_at DESC,id ASC"
        } else {
            " ORDER BY e.received_at DESC,e.id ASC"
        };
        qb.push(order)
            .push(" LIMIT ")
            .push_bind(query.limit)
            .push(" OFFSET ")
            .push_bind(query.offset);
        if words.is_some() {
            qb.push(") hits").push(order);
        }
        let rows = qb.build().fetch_all(&mut *tx).await?;
        let mut events = vec![];
        for row in rows {
            let matched = match words {
                None => None,
                Some(_) => {
                    let tier: i32 = row.try_get("match_tier")?;
                    Some(SearchMatch {
                        field: MATCH_FIELDS[usize::try_from(tier).unwrap_or(4).min(4)],
                        words: row
                            .try_get::<Option<String>, _>("match_words")?
                            .filter(|w| !w.trim().is_empty()),
                    })
                }
            };
            if let Some(event) = crate::event::row_to_stored_event(row)? {
                events.push(ArtifactRow { event, matched });
            }
        }
        tx.commit().await?;
        Ok((events, 0))
    }
}
