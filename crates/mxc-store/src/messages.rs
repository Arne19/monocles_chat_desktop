//! Conversations + message rows.

use crate::{Result, Store};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

/// Most retractions kept per conversation for messages that haven't arrived (yet).
const MAX_PENDING_RETRACTIONS: i64 = 500;

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    pub id: i64,
    pub conversation_id: i64,
    pub stanza_id: Option<String>,
    pub origin_id: Option<String>,
    pub counterpart: String,
    pub direction: String,
    pub body: Option<String>,
    pub encryption: String,
    pub state: String,
    pub edited_of: Option<String>,
    pub retracted: bool,
    pub attachment: Option<String>,
    pub reply_to: Option<String>,
    pub omemo_fingerprint: Option<String>,
    pub timestamp: String,
    /// XEP-7397 thread id — set for WebXDC `.xdc` app messages (the instance key).
    pub thread: Option<String>,
    /// XEP-0425: the tombstone was made by a room moderator, not the sender.
    pub moderated: bool,
    /// XEP-0425: the moderator's reason, if one was given.
    pub moderation_reason: Option<String>,
    /// XEP-0393: the sender asked for the body not to be styled.
    pub unstyled: bool,
}

/// One full-text search hit: a message joined with its conversation, for the chats-list
/// message search. Columns are aliased in `search_messages` to match these field names.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageSearchRow {
    pub message_id: i64,
    pub conversation_id: i64,
    pub conv_jid: String,
    pub conv_kind: String,
    pub conv_name: Option<String>,
    pub conv_encryption: String,
    /// The id others reference (origin id, else stanza id) — the jump-to target.
    pub marker: Option<String>,
    pub body: Option<String>,
    pub direction: String,
    pub counterpart: String,
    pub timestamp: String,
}

/// An outgoing message queued while offline, to be sent by the outbox on reconnect.
#[derive(Debug, Clone)]
pub struct PendingMessage {
    pub origin_id: String,
    /// Recipient (bare JID for 1:1, full occupant JID for a MUC private message).
    pub to: String,
    pub body: String,
    pub encryption: String,
    pub reply_to: Option<String>,
}

/// A message about to be persisted.
#[derive(Debug, Clone)]
pub struct NewMessage {
    pub conversation_id: i64,
    pub stanza_id: Option<String>,
    pub origin_id: Option<String>,
    pub counterpart: String,
    pub direction: Direction,
    pub body: Option<String>,
    pub encryption: String,
    pub reply_to: Option<String>,
    pub omemo_fingerprint: Option<String>,
    /// XEP-0066/0363 attachment metadata (JSON: `{"url":…,"mime":…}`). Set for file messages
    /// that carry a caption — the caption lives in `body`, the file URL here — so the file is
    /// rendered separately from the caption text. `None` for plain text / caption-less files.
    pub attachment: Option<String>,
    /// XEP-0421 occupant id (MUC messages only), for reaction attribution.
    pub occupant_id: Option<String>,
    /// RFC3339 / `datetime('now')`-compatible timestamp (delay-corrected).
    pub timestamp: String,
    /// XEP-7397 thread id — set for WebXDC `.xdc` app messages (the instance key).
    pub thread: Option<String>,
    /// XEP-0393 `<unstyled/>`. Like `attachment`, not part of the INSERT; persist_and_emit
    /// sets it right after.
    pub unstyled: bool,
    /// Disappearing messages: the timer (seconds) this message carries, 0 = none. Like
    /// `attachment`, set right after the INSERT (see `Store::set_message_ephemeral`).
    pub ephemeral_timer: i64,
}

/// The `muc_occupants.nick` key of an offline member's row. A control character can't occur in
/// an XMPP resourcepart, so no occupant nick can collide with it (they used to be keyed by the
/// bare JID, which an occupant could simply pick as their nick). Migration 0023 has the same
/// format.
pub fn member_placeholder(real_bare: &str) -> String {
    format!("\u{1}member:{real_bare}")
}

fn is_member_placeholder(nick: &str) -> bool {
    nick.starts_with('\u{1}')
}

/// What a retraction/moderation removed from a message: the old `body` and `attachment`, so
/// the caller can drop media files cached for them (if nothing else still uses them).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Tombstone {
    pub body: Option<String>,
    pub attachment: Option<String>,
}

impl Store {
    /// Find or create a conversation row for (account, jid).
    pub async fn conversation_id(
        &self,
        account_id: i64,
        jid: &str,
        kind: &str,
    ) -> Result<i64> {
        // PQ OMEMO2 is on by default for new 1:1 chats; MUCs start plaintext (group OMEMO
        // would need per-member device lists, not yet wired). Existing rows keep their
        // mode (the ON CONFLICT clause is a no-op update).
        // Group chats + MUC private messages aren't OMEMO-encrypted to a real JID; 1:1 is.
        let default_encryption = if kind == "chat" { "omemo2" } else { "none" };
        // Group chats default to mentions-only; 1:1 chats and MUC PMs notify for all.
        let default_notify = if kind == "muc" { "mentioned" } else { "all" };
        let rec = sqlx::query!(
            r#"
            INSERT INTO conversations (account_id, jid, kind, encryption, notify) VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(account_id, jid) DO UPDATE SET pending = 0
            RETURNING id as "id!: i64"
            "#,
            account_id,
            jid,
            kind,
            default_encryption,
            default_notify
        )
        .fetch_one(self.pool())
        .await?;
        Ok(rec.id)
    }

    /// Like [`Self::conversation_id`], for a stanza that just arrived: a conversation created
    /// here stays hidden from [`Self::conversations`] (`pending`) until a message is stored in
    /// it, so a bodyless stanza (receipt, chat state, ...) from anyone can't add an empty chat.
    /// An existing row is returned unchanged.
    pub async fn conversation_id_incoming(
        &self,
        account_id: i64,
        jid: &str,
        kind: &str,
    ) -> Result<i64> {
        let default_encryption = if kind == "chat" { "omemo2" } else { "none" };
        let default_notify = if kind == "muc" { "mentioned" } else { "all" };
        let id: i64 = sqlx::query_scalar(
            r#"INSERT INTO conversations (account_id, jid, kind, encryption, notify, pending)
               VALUES (?1, ?2, ?3, ?4, ?5, 1)
               ON CONFLICT(account_id, jid) DO UPDATE SET jid = jid
               RETURNING id"#,
        )
        .bind(account_id)
        .bind(jid)
        .bind(kind)
        .bind(default_encryption)
        .bind(default_notify)
        .fetch_one(self.pool())
        .await?;
        Ok(id)
    }

    /// Whether any message that isn't retracted still names `url` in its body or attachment, in
    /// any conversation or account. Cached media is keyed by URL, so the same file can belong to
    /// messages in several chats; a retraction must not delete it from under the others.
    pub async fn media_url_in_use(&self, url: &str) -> Result<bool> {
        let hit: Option<i64> = sqlx::query_scalar(
            r#"SELECT 1 FROM messages
               WHERE retracted = 0 AND (instr(body, ?1) > 0 OR instr(attachment, ?1) > 0)
               LIMIT 1"#,
        )
        .bind(url)
        .fetch_optional(self.pool())
        .await?;
        Ok(hit.is_some())
    }

    /// The stored row `msg` duplicates, if any. A matching `stanza_id` is always a duplicate
    /// (the archive assigns it; callers only pass trusted ones). A matching `origin_id` is chosen
    /// by the sender, so it only counts for the same direction and the same sender: in a group
    /// chat the same occupant id when both are known, else the same occupant address.
    /// Otherwise another occupant could store a message under someone's origin-id first and
    /// have the real one dropped as a "duplicate". Our own messages (`out`) and a 1:1 chat
    /// (only the peer writes in it) need no sender check.
    async fn duplicate_of(&self, msg: &NewMessage) -> Result<Option<i64>> {
        if let Some(sid) = msg.stanza_id.as_deref() {
            let hit: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM messages WHERE conversation_id = ?1 AND stanza_id = ?2 LIMIT 1",
            )
            .bind(msg.conversation_id)
            .bind(sid)
            .fetch_optional(self.pool())
            .await?;
            if hit.is_some() {
                return Ok(hit);
            }
        }
        let Some(oid) = msg.origin_id.as_deref() else {
            return Ok(None);
        };
        let candidates: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(
            r#"SELECT id, direction, counterpart, occupant_id FROM messages
               WHERE conversation_id = ?1 AND origin_id = ?2
               ORDER BY id DESC"#,
        )
        .bind(msg.conversation_id)
        .bind(oid)
        .fetch_all(self.pool())
        .await?;
        if candidates.is_empty() {
            return Ok(None);
        }
        let direction = msg.direction.as_str();
        let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM conversations WHERE id = ?1")
            .bind(msg.conversation_id)
            .fetch_optional(self.pool())
            .await?;
        let group = kind.as_deref() == Some("muc");
        // In a room, an archive copy of our own message that couldn't be proven ours stays
        // incoming; it still duplicates our outgoing row when it comes from us by the same rule
        // process_payload uses: our occupant id, else our nick.
        let (self_occupant, self_nick) = if group {
            (
                self.muc_self_occupant(msg.conversation_id).await?,
                self.muc_nick(msg.conversation_id).await?,
            )
        } else {
            (None, None)
        };
        let from_us = |counterpart: &str, occupant: Option<&str>| match (occupant, self_occupant.as_deref()) {
            (Some(occ), Some(own)) => occ == own,
            _ => self_nick.as_deref().is_some_and(|nick| {
                counterpart.rsplit_once('/').is_some_and(|(_, n)| n == nick)
            }),
        };
        Ok(candidates
            .into_iter()
            .find(|(_, dir, counterpart, occupant)| {
                if dir != direction {
                    // only an own echo in a room can meet our own row from the other side
                    return group
                        && if direction == "in" {
                            from_us(&msg.counterpart, msg.occupant_id.as_deref())
                        } else {
                            from_us(counterpart, occupant.as_deref())
                        };
                }
                if direction == "out" || !group {
                    return true;
                }
                match (occupant.as_deref(), msg.occupant_id.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    _ => counterpart.eq_ignore_ascii_case(&msg.counterpart),
                }
            })
            .map(|(id, ..)| id))
    }

    /// Insert a message, deduplicating on (stanza_id|origin_id) within the conversation.
    /// Returns the row id, or `None` if it was a duplicate that we skipped.
    pub async fn insert_message(&self, msg: &NewMessage) -> Result<Option<i64>> {
        // Serialize the dedup-check + insert so two concurrent deliveries of the same message
        // (e.g. live groupchat + MAM catch-up) can't both miss the dedup and double-insert.
        let _guard = self.insert_lock.lock().await;
        // A disappearing message that already expired here stays gone, whoever sends us
        // another copy of it.
        {
            let markers: Vec<&str> =
                [msg.stanza_id.as_deref(), msg.origin_id.as_deref()].into_iter().flatten().collect();
            if !markers.is_empty() && self.was_expired(msg.conversation_id, &markers).await? {
                return Ok(None);
            }
        }
        // Dedup: a matching origin-id or stanza-id in the same conversation means we've
        // already stored this (e.g. carbon + MAM, or our own echo).
        if msg.stanza_id.is_some() || msg.origin_id.is_some() {
            let existing = self.duplicate_of(msg).await?;
            if let Some(row) = existing {
                // Already stored (e.g. our own message now reflected by the MUC). Backfill any
                // ids we didn't have at first sight — crucially the room-assigned stanza-id and
                // our occupant-id — so reactions, which reference the stanza-id, can match it.
                sqlx::query!(
                    r#"UPDATE messages
                       SET stanza_id = COALESCE(stanza_id, ?2),
                           occupant_id = COALESCE(occupant_id, ?3)
                       WHERE id = ?1"#,
                    row,
                    msg.stanza_id,
                    msg.occupant_id,
                )
                .execute(self.pool())
                .await?;
                return Ok(None);
            }
        }

        let dir = msg.direction.as_str();
        let rec = sqlx::query!(
            r#"
            INSERT INTO messages
              (conversation_id, stanza_id, origin_id, counterpart, direction, body,
               encryption, reply_to, omemo_fingerprint, occupant_id, timestamp, thread)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            RETURNING id as "id!: i64"
            "#,
            msg.conversation_id,
            msg.stanza_id,
            msg.origin_id,
            msg.counterpart,
            dir,
            msg.body,
            msg.encryption,
            msg.reply_to,
            msg.omemo_fingerprint,
            msg.occupant_id,
            msg.timestamp,
            msg.thread,
        )
        .fetch_one(self.pool())
        .await?;

        // A stored message makes a conversation created by an incoming stanza visible.
        sqlx::query!(
            "UPDATE conversations SET last_active = ?1, pending = 0 WHERE id = ?2",
            msg.timestamp,
            msg.conversation_id
        )
        .execute(self.pool())
        .await?;

        Ok(Some(rec.id))
    }

    /// Newest-last page of messages for a conversation.
    pub async fn recent_messages(
        &self,
        conversation_id: i64,
        limit: i64,
    ) -> Result<Vec<MessageRow>> {
        let mut rows = sqlx::query_as::<_, MessageRow>(
            r#"SELECT id, conversation_id, stanza_id, origin_id, counterpart, direction,
                      body, encryption, state, edited_of, retracted, attachment, reply_to,
                      omemo_fingerprint, timestamp, thread, moderated, moderation_reason, unstyled
               FROM messages WHERE conversation_id = ?1
               ORDER BY timestamp DESC, id DESC LIMIT ?2"#,
        )
        .bind(conversation_id)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        rows.reverse();
        Ok(rows)
    }

    /// Full-text (substring) search over message bodies, newest first. Used by the chats-list
    /// message search. With `scope_jid` empty it spans all of the account's conversations; set
    /// to a conversation's JID it searches just that chat (the Signal-style scoped search). The
    /// query is a literal substring — `%`, `_` and `\` are escaped so they can't act as
    /// LIKE wildcards.
    pub async fn search_messages(
        &self,
        account_id: i64,
        query: &str,
        scope_jid: &str,
        limit: i64,
    ) -> Result<Vec<MessageSearchRow>> {
        let escaped = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        let rows = sqlx::query_as::<_, MessageSearchRow>(
            r#"SELECT m.id AS message_id, m.conversation_id AS conversation_id,
                      c.jid AS conv_jid, c.kind AS conv_kind, c.name AS conv_name,
                      c.encryption AS conv_encryption,
                      COALESCE(m.origin_id, m.stanza_id) AS marker,
                      m.body AS body, m.direction AS direction,
                      m.counterpart AS counterpart, m.timestamp AS timestamp
               FROM messages m
               JOIN conversations c ON c.id = m.conversation_id
               WHERE c.account_id = ?1 AND c.archived = 0 AND m.retracted = 0
                     AND m.body IS NOT NULL AND m.body LIKE ?2 ESCAPE '\'
                     AND (?4 = '' OR c.jid = ?4)
               ORDER BY m.timestamp DESC, m.id DESC
               LIMIT ?3"#,
        )
        .bind(account_id)
        .bind(pattern)
        .bind(limit)
        .bind(scope_jid)
        .fetch_all(self.pool())
        .await?;
        Ok(rows)
    }

    /// How many messages in `conversation_id` are at least as recent as `message_id`
    /// (the message itself plus everything newer). Lets the chat view load exactly enough
    /// recent history with `recent_messages` to include a given (possibly old) message.
    pub async fn count_since(&self, conversation_id: i64, message_id: i64) -> Result<i64> {
        let rec = sqlx::query!(
            r#"SELECT COUNT(*) AS "n!: i64"
               FROM messages m
               JOIN messages t ON t.id = ?2
               WHERE m.conversation_id = ?1
                     AND (m.timestamp > t.timestamp
                          OR (m.timestamp = t.timestamp AND m.id >= t.id))"#,
            conversation_id,
            message_id,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(rec.n)
    }

    /// Backfill the room-assigned stanza-id (and occupant-id) onto an already-stored message,
    /// matched by its origin-id within the conversation. Used when our own encrypted MUC message
    /// is reflected by the room — we can't decrypt the echo, but still want its stanza-id so
    /// reactions to our own messages resolve. No-op if the row isn't found.
    pub async fn backfill_stanza_id(
        &self,
        conversation_id: i64,
        origin_id: &str,
        stanza_id: &str,
        occupant_id: Option<&str>,
    ) -> Result<()> {
        sqlx::query!(
            r#"UPDATE messages
               SET stanza_id = COALESCE(stanza_id, ?3),
                   occupant_id = COALESCE(occupant_id, ?4)
               WHERE conversation_id = ?1 AND origin_id = ?2"#,
            conversation_id,
            origin_id,
            stanza_id,
            occupant_id,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Update delivery state by stanza/origin id (receipts XEP-0184, markers XEP-0333).
    pub async fn set_message_state(&self, marker_id: &str, state: &str) -> Result<()> {
        sqlx::query!(
            r#"UPDATE messages SET state = ?1
               WHERE stanza_id = ?2 OR origin_id = ?2"#,
            state,
            marker_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Outgoing messages queued while offline (state = 'pending'), oldest first, for the outbox
    /// to flush on reconnect. Carries everything needed to rebuild + send the stanza.
    pub async fn pending_messages(&self, account_id: i64) -> Result<Vec<PendingMessage>> {
        let rows = sqlx::query!(
            r#"SELECT m.origin_id as "origin_id!: String",
                      m.counterpart as "to!: String",
                      m.body as "body!: String",
                      m.encryption as "encryption!: String",
                      m.reply_to as "reply_to: String"
               FROM messages m
               JOIN conversations c ON c.id = m.conversation_id
               WHERE c.account_id = ?1 AND m.direction = 'out' AND m.state = 'pending'
                     AND m.origin_id IS NOT NULL AND m.body IS NOT NULL
               ORDER BY m.id"#,
            account_id
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| PendingMessage {
                origin_id: r.origin_id,
                to: r.to,
                body: r.body,
                encryption: r.encryption,
                reply_to: r.reply_to,
            })
            .collect())
    }

    /// Persist an outgoing message as `pending` (composed locally, not yet sent) and return the
    /// stored row. Used by the UI to render + queue a send without waiting on the network/core:
    /// the row shows immediately ("sending…") and the outbox flushes it on (re)connect. Keyed
    /// by `origin_id`, so a later core/echo insert with the same id dedups instead of duplicating.
    pub async fn queue_outgoing(
        &self,
        conversation_id: i64,
        to: &str,
        body: &str,
        encryption: &str,
        reply_to: Option<&str>,
        origin_id: &str,
        timestamp: &str,
    ) -> Result<Option<MessageRow>> {
        let msg = NewMessage {
            conversation_id,
            stanza_id: None,
            origin_id: Some(origin_id.to_string()),
            counterpart: to.to_string(),
            direction: Direction::Out,
            body: Some(body.to_string()),
            encryption: encryption.to_string(),
            reply_to: reply_to.map(str::to_string),
            omemo_fingerprint: None,
            attachment: None,
            occupant_id: None,
            timestamp: timestamp.to_string(),
            thread: None,
            unstyled: false,
            ephemeral_timer: 0,
        };
        // Dedup-aware: if this id already exists (e.g. a retry), don't double-insert.
        if self.insert_message(&msg).await?.is_none() {
            return self.message_by_marker(conversation_id, origin_id).await;
        }
        self.set_message_state(origin_id, "pending").await?;
        self.message_by_marker(conversation_id, origin_id).await
    }

    /// Look up a stored message by either its origin-id or server stanza-id within a
    /// conversation. Used to target corrections/retractions/reactions.
    pub async fn message_by_marker(
        &self,
        conversation_id: i64,
        marker_id: &str,
    ) -> Result<Option<MessageRow>> {
        let row = sqlx::query_as::<_, MessageRow>(
            r#"SELECT id, conversation_id, stanza_id, origin_id, counterpart, direction,
                      body, encryption, state, edited_of, retracted, attachment, reply_to,
                      omemo_fingerprint, timestamp, thread, moderated, moderation_reason, unstyled
               FROM messages
               WHERE conversation_id = ?1 AND (origin_id = ?2 OR stanza_id = ?2)
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(marker_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row)
    }

    /// Like [`Self::message_by_marker`], but only one of *our own* messages (`direction = 'out'`):
    /// the target of a correction or retraction we send. Ids are chosen by senders, so without
    /// the direction filter an incoming message carrying the same id could be the one we
    /// rewrite or tombstone locally.
    async fn own_message_by_marker(
        &self,
        conversation_id: i64,
        marker_id: &str,
    ) -> Result<Option<MessageRow>> {
        let row = sqlx::query_as::<_, MessageRow>(
            r#"SELECT id, conversation_id, stanza_id, origin_id, counterpart, direction,
                      body, encryption, state, edited_of, retracted, attachment, reply_to,
                      omemo_fingerprint, timestamp, thread, moderated, moderation_reason, unstyled
               FROM messages
               WHERE conversation_id = ?1 AND (origin_id = ?2 OR stanza_id = ?2)
                 AND direction = 'out'
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(marker_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(row)
    }

    /// The id a correction of our own message `marker_id` names it by (XEP-0308: the id the
    /// original was sent with): its origin-id, else the sender's stanza `id` (our message from
    /// monocles Android or Conversations in a room that keeps message ids carries no origin-id),
    /// and the room's stanza-id only as a last resort - Conversations doesn't match that one.
    /// `None` if `marker_id` names no message of ours.
    pub async fn correction_wire_id(&self, conversation_id: i64, marker_id: &str) -> Result<Option<String>> {
        let id: Option<Option<String>> = sqlx::query_scalar(
            r#"SELECT COALESCE(origin_id, remote_id, stanza_id) FROM messages
               WHERE conversation_id = ?1 AND (origin_id = ?2 OR stanza_id = ?2)
                 AND direction = 'out'
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(marker_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(id.flatten())
    }

    /// XEP-0308: replace the body of the message targeted by `target_marker`, recording
    /// the edit pointer. No sender check — only for edits *we* make locally; incoming
    /// corrections go through [`Self::find_from_sender`] + [`Self::correct_message`].
    /// Returns the edited row id if found.
    pub async fn apply_correction(
        &self,
        conversation_id: i64,
        target_marker: &str,
        new_body: &str,
    ) -> Result<Option<i64>> {
        let Some(orig) = self.own_message_by_marker(conversation_id, target_marker).await? else {
            return Ok(None);
        };
        sqlx::query!(
            r#"UPDATE messages SET body = ?1, edited_of = ?2 WHERE id = ?3"#,
            new_body,
            target_marker,
            orig.id,
        )
        .execute(self.pool())
        .await?;
        Ok(Some(orig.id))
    }

    /// XEP-0424: tombstone the targeted message — per spec the content AND its metadata go
    /// (body, attachment, correction/reply links, fingerprint, reactions); only a minimal
    /// stub row remains. Returns the message id and the body/attachment it had, so callers can also
    /// drop any media-cache file downloaded for it. No sender check — only for retractions
    /// *we* make locally; incoming ones go through [`Self::find_from_sender`] +
    /// [`Self::retract_message_id`].
    pub async fn retract_message(
        &self,
        conversation_id: i64,
        target_marker: &str,
    ) -> Result<Option<(i64, Tombstone)>> {
        let Some(orig) = self.own_message_by_marker(conversation_id, target_marker).await? else {
            return Ok(None);
        };
        sqlx::query!(
            r#"UPDATE messages SET retracted = 1, body = NULL, attachment = NULL,
               edited_of = NULL, reply_to = NULL, omemo_fingerprint = NULL WHERE id = ?1"#,
            orig.id,
        )
        .execute(self.pool())
        .await?;
        sqlx::query!("DELETE FROM reactions WHERE message_id = ?1", orig.id)
            .execute(self.pool())
            .await?;
        self.drop_pin(orig.id).await?;
        self.drop_live_location(orig.id).await?;
        Ok(Some((orig.id, Tombstone { body: orig.body, attachment: orig.attachment })))
    }

    /// The newest non-retracted message in `conversation_id` with marker `marker_id` that was
    /// sent by the same party as an incoming correction/retraction: same `direction`, and — when
    /// `occupant_id` is given (MUC) — the same XEP-0421 occupant id. This is the authorization
    /// for XEP-0308/0424: only the original sender may edit or retract a message (Conversations'
    /// `findMessageWithUuidOrRemoteId` filter).
    ///
    /// With `fingerprint = Some(fp)` (corrections), a message received under an OMEMO fingerprint
    /// additionally only matches an edit made under that *same* fingerprint (`fp` = `None` for a
    /// plaintext edit matches only unencrypted originals) — monocles Android's
    /// `fingerprintsMatch`: otherwise the peer's server could forge a plaintext correction that
    /// rewrites an encrypted message. Retractions use the same rule; only a XEP-0425 moderation
    /// (from the room itself, via [`Self::find_by_stanza_id`]) is exempt.
    pub async fn find_from_sender(
        &self,
        conversation_id: i64,
        marker_id: &str,
        direction: &str,
        occupant_id: Option<&str>,
        fingerprint: Option<Option<&str>>,
    ) -> Result<Option<i64>> {
        let (check_fp, fp) = match fingerprint {
            Some(fp) => (1i64, fp),
            None => (0i64, None),
        };
        let id: Option<i64> = sqlx::query_scalar(
            r#"SELECT id FROM messages
               WHERE conversation_id = ?1 AND (origin_id = ?2 OR stanza_id = ?2 OR remote_id = ?2)
                     AND direction = ?3 AND (?4 IS NULL OR occupant_id = ?4)
                     AND retracted = 0
                     AND (?5 = 0 OR omemo_fingerprint IS NULL OR omemo_fingerprint = ?6)
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(marker_id)
        .bind(direction)
        .bind(occupant_id)
        .bind(check_fp)
        .bind(fp)
        .fetch_optional(self.pool())
        .await?;
        Ok(id)
    }

    /// The direction (`in`/`out`) of the newest message in `conversation_id` whose stanza-id is
    /// `stanza_id`. In a group chat a reply names the room's stanza-id; the sender-chosen
    /// origin-id is not used to resolve it.
    pub async fn direction_by_stanza_id(&self, conversation_id: i64, stanza_id: &str) -> Result<Option<String>> {
        let direction: Option<String> = sqlx::query_scalar(
            r#"SELECT direction FROM messages
               WHERE conversation_id = ?1 AND stanza_id = ?2
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(stanza_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(direction)
    }

    /// Whether `marker_id` names a message of this sender side (same rules as
    /// [`Self::find_from_sender`], fingerprint aside) that is already retracted. A correction of
    /// such a message is dropped: retracted is final, and a late correction (archive catch-up,
    /// a re-delivered stanza) must neither bring the content back nor show up as a new message.
    pub async fn retracted_from_sender(
        &self,
        conversation_id: i64,
        marker_id: &str,
        direction: &str,
        occupant_id: Option<&str>,
    ) -> Result<bool> {
        let found: Option<i64> = sqlx::query_scalar(
            r#"SELECT id FROM messages
               WHERE conversation_id = ?1 AND (origin_id = ?2 OR stanza_id = ?2 OR remote_id = ?2)
                     AND direction = ?3 AND (?4 IS NULL OR occupant_id = ?4)
                     AND retracted = 1
               LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(marker_id)
        .bind(direction)
        .bind(occupant_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(found.is_some())
    }

    /// The newest non-retracted message in `conversation_id` with archive id `stanza_id` (a
    /// XEP-0425 moderation from the room references the room-assigned stanza-id only).
    /// Also finds a message by the stanza-id of one of its corrections ([`Self::add_message_version`]).
    pub async fn find_by_stanza_id(&self, conversation_id: i64, stanza_id: &str) -> Result<Option<i64>> {
        let id: Option<i64> = sqlx::query_scalar(
            r#"SELECT id FROM messages
               WHERE conversation_id = ?1 AND retracted = 0
                 AND (stanza_id = ?2
                      OR id IN (SELECT message_id FROM message_versions WHERE stanza_id = ?2))
               ORDER BY id DESC LIMIT 1"#,
        )
        .bind(conversation_id)
        .bind(stanza_id)
        .fetch_optional(self.pool())
        .await?;
        Ok(id)
    }

    /// Remember a XEP-0425 moderation of room stanza-id `stanza_id` whose message we don't have
    /// (yet), so it is dropped if it arrives later.
    pub async fn add_pending_moderation(&self, conversation_id: i64, stanza_id: &str) -> Result<()> {
        sqlx::query("INSERT OR IGNORE INTO pending_moderations (conversation_id, stanza_id) VALUES (?1, ?2)")
            .bind(conversation_id)
            .bind(stanza_id)
            .execute(self.pool())
            .await?;
        // Bounded like pending_retractions: the room sends these, but nothing ever consumes one
        // whose message never arrives.
        sqlx::query(
            "DELETE FROM pending_moderations
             WHERE conversation_id = ?1 AND rowid NOT IN (
                 SELECT rowid FROM pending_moderations WHERE conversation_id = ?1
                 ORDER BY rowid DESC LIMIT ?2)",
        )
        .bind(conversation_id)
        .bind(MAX_PENDING_RETRACTIONS)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Remember the room stanza-id of a correction `message_id` received (XEP-0308): in the
    /// room archive the correction is a message of its own, which a moderation of this message
    /// has to remove too.
    pub async fn add_message_version(&self, message_id: i64, stanza_id: &str) -> Result<()> {
        sqlx::query("INSERT OR IGNORE INTO message_versions (message_id, stanza_id) VALUES (?1, ?2)")
            .bind(message_id)
            .bind(stanza_id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Every room stanza-id of message `message_id`: its own (if any) first, then those of
    /// the corrections it received.
    pub async fn message_stanza_ids(&self, message_id: i64) -> Result<Vec<String>> {
        let own: Option<Option<String>> = sqlx::query_scalar("SELECT stanza_id FROM messages WHERE id = ?1")
            .bind(message_id)
            .fetch_optional(self.pool())
            .await?;
        let versions: Vec<String> = sqlx::query_scalar(
            "SELECT stanza_id FROM message_versions WHERE message_id = ?1 ORDER BY rowid",
        )
        .bind(message_id)
        .fetch_all(self.pool())
        .await?;
        let mut ids: Vec<String> = own.flatten().into_iter().collect();
        for v in versions {
            if !ids.contains(&v) {
                ids.push(v);
            }
        }
        Ok(ids)
    }

    /// Whether room stanza-id `stanza_id` was moderated before its message arrived; consumes
    /// the record.
    pub async fn take_pending_moderation(&self, conversation_id: i64, stanza_id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM pending_moderations WHERE conversation_id = ?1 AND stanza_id = ?2")
            .bind(conversation_id)
            .bind(stanza_id)
            .execute(self.pool())
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Mark one of our own messages that reached us from elsewhere (a sent carbon, our room's
    /// reflection of what another of our devices sent) as sent: it was, or we couldn't have it.
    /// Without this it keeps the `queued` default and shows as still waiting to go out.
    pub async fn mark_received_own_sent(&self, message_id: i64) -> Result<()> {
        sqlx::query("UPDATE messages SET state = 'sent' WHERE id = ?1 AND direction = 'out' AND state = 'queued'")
            .bind(message_id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Record the sender's stanza `id` of a stored message (see migration 0020): an edit
    /// target, never a dedup key.
    pub async fn set_remote_id(&self, message_id: i64, remote_id: &str) -> Result<()> {
        sqlx::query("UPDATE messages SET remote_id = ?1 WHERE id = ?2")
            .bind(remote_id)
            .bind(message_id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// Remember a XEP-0424 retraction of `target_id` whose message we don't have (yet), with
    /// the sender binding [`Self::find_from_sender`] would have applied, so the message is
    /// tombstoned if it arrives later. `any_own_device`: an encrypted retraction of our own
    /// message by one of our own devices, which matches whatever own-device fingerprint the
    /// message carries.
    pub async fn add_pending_retraction(
        &self,
        conversation_id: i64,
        target_id: &str,
        direction: &str,
        occupant_id: Option<&str>,
        fingerprint: Option<&str>,
        any_own_device: bool,
    ) -> Result<()> {
        sqlx::query(
            "INSERT OR IGNORE INTO pending_retractions
               (conversation_id, target_id, direction, occupant_id, omemo_fingerprint, any_own_device)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(conversation_id)
        .bind(target_id)
        .bind(direction)
        .bind(occupant_id)
        .bind(fingerprint)
        .bind(any_own_device)
        .execute(self.pool())
        .await?;
        // Bounded: keep the newest MAX_PENDING_RETRACTIONS per conversation.
        sqlx::query(
            "DELETE FROM pending_retractions
             WHERE conversation_id = ?1 AND rowid NOT IN (
                 SELECT rowid FROM pending_retractions WHERE conversation_id = ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2)",
        )
        .bind(conversation_id)
        .bind(MAX_PENDING_RETRACTIONS)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Whether a message about to be stored (marker ids `ids`, sent from `direction` /
    /// `occupant_id` under `fingerprint`) was retracted before it arrived; consumes the record.
    /// Same rules as [`Self::find_from_sender`]: the occupant must match when the retraction
    /// named one, and an encrypted message only falls to a retraction made under its own
    /// fingerprint.
    pub async fn take_pending_retraction(
        &self,
        conversation_id: i64,
        ids: &[&str],
        direction: &str,
        occupant_id: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<bool> {
        for id in ids {
            let done = sqlx::query(
                "DELETE FROM pending_retractions
                 WHERE conversation_id = ?1 AND target_id = ?2 AND direction = ?3
                       AND (occupant_id IS NULL OR occupant_id = ?4)
                       AND (any_own_device = 1 OR ?5 IS NULL OR omemo_fingerprint = ?5)",
            )
            .bind(conversation_id)
            .bind(id)
            .bind(direction)
            .bind(occupant_id)
            .bind(fingerprint)
            .execute(self.pool())
            .await?;
            if done.rows_affected() > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Room stanza-ids of the newest (at most `limit`) not yet retracted messages one occupant
    /// sent in `conversation_id` — the targets of "moderate recent messages" after a ban. The
    /// sender is matched by XEP-0421 occupant-id when known (stable across nick changes), else
    /// by their occupant JID (`room@host/nick`).
    pub async fn recent_room_stanza_ids_from(
        &self,
        conversation_id: i64,
        occupant_id: Option<&str>,
        occupant_jid: &str,
        limit: i64,
    ) -> Result<Vec<String>> {
        let rows: Vec<(i64, String)> = sqlx::query_as(
            r#"SELECT id, stanza_id FROM messages
               WHERE conversation_id = ?1 AND direction = 'in' AND retracted = 0
                 AND stanza_id IS NOT NULL
                 AND (occupant_id = ?2 OR (?2 IS NULL AND counterpart = ?3))
               ORDER BY timestamp DESC, id DESC LIMIT ?4"#,
        )
        .bind(conversation_id)
        .bind(occupant_id)
        .bind(occupant_jid)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        // Each message's corrections too: they are separate messages in the room archive.
        let mut ids = Vec::with_capacity(rows.len());
        for (mid, sid) in rows {
            ids.push(sid);
            let versions: Vec<String> =
                sqlx::query_scalar("SELECT stanza_id FROM message_versions WHERE message_id = ?1")
                    .bind(mid)
                    .fetch_all(self.pool())
                    .await?;
            for v in versions {
                if !ids.contains(&v) {
                    ids.push(v);
                }
            }
        }
        Ok(ids)
    }

    /// XEP-0308: replace the body of message `message_id` (already authorized by the caller
    /// via [`Self::find_from_sender`]). The row takes the *correction's* encryption and
    /// fingerprint, so a plaintext correction of an encrypted message can't keep the lock.
    pub async fn correct_message(
        &self,
        message_id: i64,
        target_marker: &str,
        new_body: &str,
        encryption: &str,
        fingerprint: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            r#"UPDATE messages SET body = ?1, edited_of = ?2, encryption = ?3, omemo_fingerprint = ?4
               WHERE id = ?5"#,
        )
        .bind(new_body)
        .bind(target_marker)
        .bind(encryption)
        .bind(fingerprint)
        .bind(message_id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// XEP-0424 tombstone of message `message_id` (already authorized by the caller); same
    /// effect as [`Self::retract_message`]. Returns the body/attachment it had.
    pub async fn retract_message_id(&self, message_id: i64) -> Result<Tombstone> {
        self.tombstone_message_id(message_id, false, None).await
    }

    /// XEP-0425 tombstone of message `message_id` by a room moderator (already authorized by
    /// the caller: the moderation came from the room itself). Like
    /// [`Self::retract_message_id`], but records the moderation and its `reason`.
    pub async fn moderate_message_id(&self, message_id: i64, reason: Option<&str>) -> Result<Tombstone> {
        self.tombstone_message_id(message_id, true, reason).await
    }

    async fn tombstone_message_id(
        &self,
        message_id: i64,
        moderated: bool,
        reason: Option<&str>,
    ) -> Result<Tombstone> {
        let old: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT body, attachment FROM messages WHERE id = ?1")
                .bind(message_id)
                .fetch_optional(self.pool())
                .await?;
        sqlx::query(
            r#"UPDATE messages SET retracted = 1, body = NULL, attachment = NULL,
               edited_of = NULL, reply_to = NULL, omemo_fingerprint = NULL,
               moderated = ?2, moderation_reason = ?3 WHERE id = ?1"#,
        )
        .bind(message_id)
        .bind(moderated)
        .bind(reason)
        .execute(self.pool())
        .await?;
        sqlx::query("DELETE FROM reactions WHERE message_id = ?1")
            .bind(message_id)
            .execute(self.pool())
            .await?;
        self.drop_pin(message_id).await?;
        self.drop_live_location(message_id).await?;
        let (body, attachment) = old.unwrap_or_default();
        Ok(Tombstone { body, attachment })
    }

    /// XEP-0184/0333 from the counterpart: advance the delivery state of one of *our* messages
    /// in `conversation_id` (never another conversation's, never an incoming one), and never
    /// downgrade `displayed` back to `received`. Returns whether a row changed.
    pub async fn mark_outgoing_state(
        &self,
        conversation_id: i64,
        marker_id: &str,
        state: &str,
    ) -> Result<bool> {
        let res = sqlx::query(
            r#"UPDATE messages SET state = ?1
               WHERE conversation_id = ?2 AND direction = 'out'
                     AND (stanza_id = ?3 OR origin_id = ?3)
                     AND NOT (?1 = 'received' AND state = 'displayed')"#,
        )
        .bind(state)
        .bind(conversation_id)
        .bind(marker_id)
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Attach XEP-0066/0363 media metadata JSON to a message.
    /// XEP-0393: mark a message whose sender asked for it not to be styled.
    pub async fn set_unstyled(&self, message_id: i64) -> Result<()> {
        sqlx::query("UPDATE messages SET unstyled = 1 WHERE id = ?1")
            .bind(message_id)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn set_attachment(&self, message_id: i64, attachment_json: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE messages SET attachment = ?1 WHERE id = ?2",
            attachment_json,
            message_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    // ---- reactions (XEP-0444) -------------------------------------------

    /// Replace a reactor's full reaction set for a message (XEP-0444 replace-semantics:
    /// the reactor's previous reactions are dropped and replaced with `emojis`).
    pub async fn set_reactions(
        &self,
        message_id: i64,
        reactor: &str,
        reactor_nick: Option<&str>,
        emojis: &[String],
    ) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        sqlx::query!(
            "DELETE FROM reactions WHERE message_id = ?1 AND reactor = ?2",
            message_id,
            reactor
        )
        .execute(&mut *tx)
        .await?;
        for e in emojis {
            sqlx::query!(
                "INSERT OR IGNORE INTO reactions (message_id, reactor, emoji, reactor_nick)
                 VALUES (?1, ?2, ?3, ?4)",
                message_id,
                reactor,
                e,
                reactor_nick
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// A single reactor's current emojis for a message (for toggle logic).
    pub async fn reactions_of(&self, message_id: i64, reactor: &str) -> Result<Vec<String>> {
        let rows = sqlx::query!(
            r#"SELECT emoji as "emoji!: String" FROM reactions
               WHERE message_id = ?1 AND reactor = ?2"#,
            message_id,
            reactor
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|r| r.emoji).collect())
    }

    /// (emoji, count, reactor-names) tallies for a message, most-used first. The names are a
    /// comma-separated list of who reacted with that emoji (for the UI tooltip).
    pub async fn reactions(&self, message_id: i64) -> Result<Vec<(String, i64, String)>> {
        let rows = sqlx::query!(
            r#"SELECT emoji as "emoji!: String", COUNT(*) as "n!: i64",
                      COALESCE(GROUP_CONCAT(reactor_nick, ', '), '') as "nicks!: String"
               FROM reactions WHERE message_id = ?1
               GROUP BY emoji ORDER BY COUNT(*) DESC, emoji"#,
            message_id
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|r| (r.emoji, r.n, r.nicks)).collect())
    }

    /// All reaction tallies for every message in a conversation, in ONE query (avoids an
    /// N+1 of per-message [`reactions`] calls when opening a chat). Returns flat rows
    /// `(message_id, emoji, count, nicks)` ordered by message id then most-used emoji first,
    /// so the caller can group them sequentially.
    pub async fn reactions_for_conversation(
        &self,
        conversation_id: i64,
    ) -> Result<Vec<(i64, String, i64, String)>> {
        let rows = sqlx::query!(
            r#"SELECT r.message_id as "mid!: i64", r.emoji as "emoji!: String",
                      COUNT(*) as "n!: i64",
                      COALESCE(GROUP_CONCAT(r.reactor_nick, ', '), '') as "nicks!: String"
               FROM reactions r
               JOIN messages m ON m.id = r.message_id
               WHERE m.conversation_id = ?1
               GROUP BY r.message_id, r.emoji
               ORDER BY r.message_id, COUNT(*) DESC, r.emoji"#,
            conversation_id
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|r| (r.mid, r.emoji, r.n, r.nicks)).collect())
    }

    // ---- conversation list / unread ------------------------------------

    pub async fn conversations(&self, account_id: i64) -> Result<Vec<Conversation>> {
        let rows = sqlx::query_as::<_, Conversation>(
            r#"SELECT id, jid, kind, name, encryption, unread, last_active, muc_autojoin, notify
               FROM conversations
               WHERE account_id = ?1 AND archived = 0 AND pending = 0
               ORDER BY last_active DESC NULLS LAST, COALESCE(name, jid)"#,
        )
        .bind(account_id)
        .fetch_all(self.pool())
        .await?;
        Ok(rows)
    }

    pub async fn bump_unread(&self, conversation_id: i64) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET unread = unread + 1 WHERE id = ?1",
            conversation_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn clear_unread(&self, conversation_id: i64) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET unread = 0 WHERE id = ?1",
            conversation_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// A conversation's notification mode ('all'|'mentioned'|'mentions_replies'|'none'), if the
    /// conversation exists.
    pub async fn conversation_notify_mode(&self, account_id: i64, jid: &str) -> Result<Option<String>> {
        let mode: Option<String> = sqlx::query_scalar(
            "SELECT notify FROM conversations WHERE account_id = ?1 AND jid = ?2",
        )
        .bind(account_id)
        .bind(jid)
        .fetch_optional(self.pool())
        .await?;
        Ok(mode)
    }

    /// Set a conversation's notification mode ('all'|'mentioned'|'mentions_replies'|'none').
    pub async fn set_notify_mode(&self, account_id: i64, jid: &str, mode: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET notify = ?3 WHERE account_id = ?1 AND jid = ?2",
            account_id,
            jid,
            mode
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_conversation_encryption(
        &self,
        conversation_id: i64,
        encryption: &str,
    ) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET encryption = ?1 WHERE id = ?2",
            encryption,
            conversation_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Configure a MUC conversation row (nick + autojoin), creating it if needed.
    pub async fn upsert_muc(
        &self,
        account_id: i64,
        room_jid: &str,
        name: Option<&str>,
        nick: Option<&str>,
        autojoin: bool,
    ) -> Result<i64> {
        let aj = autojoin as i64;
        // New group chats default to mentions-only ('mentioned'), like monocles Android; an
        // existing row keeps whatever notify mode the user set (ON CONFLICT leaves it alone).
        let rec = sqlx::query!(
            r#"INSERT INTO conversations (account_id, jid, kind, name, muc_nick, muc_autojoin, notify)
               VALUES (?1, ?2, 'muc', ?3, ?4, ?5, 'mentioned')
               ON CONFLICT(account_id, jid) DO UPDATE SET
                 kind = 'muc', pending = 0, name = COALESCE(excluded.name, conversations.name),
                 muc_nick = COALESCE(excluded.muc_nick, conversations.muc_nick),
                 muc_autojoin = excluded.muc_autojoin
               RETURNING id as "id!: i64""#,
            account_id, room_jid, name, nick, aj,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(rec.id)
    }

    pub async fn autojoin_mucs(&self, account_id: i64) -> Result<Vec<Conversation>> {
        let rows = sqlx::query_as::<_, Conversation>(
            r#"SELECT id, jid, kind, name, encryption, unread, last_active, muc_autojoin, notify
               FROM conversations WHERE account_id = ?1 AND kind = 'muc' AND muc_autojoin = 1"#,
        )
        .bind(account_id)
        .fetch_all(self.pool())
        .await?;
        Ok(rows)
    }

    /// Encryption mode ('none'|'omemo2') for (account, jid), if the conversation exists.
    pub async fn conversation_encryption(&self, account_id: i64, jid: &str) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT encryption as "encryption!: String" FROM conversations
               WHERE account_id = ?1 AND jid = ?2"#,
            account_id, jid
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| r.encryption))
    }

    /// The kind ('chat'|'muc') of an existing conversation for (account, jid), if any.
    pub async fn conversation_kind(&self, account_id: i64, jid: &str) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT kind as "kind!: String" FROM conversations
               WHERE account_id = ?1 AND jid = ?2"#,
            account_id, jid
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| r.kind))
    }

    /// The display name of the group chat (MUC) `jid` — its name, or the JID when unnamed — or
    /// `None` when `jid` isn't one of our group chats. Matched without regard to ASCII case (room
    /// spellings vary between bookmarks and the server).
    pub async fn muc_display_name(&self, account_id: i64, jid: &str) -> Result<Option<String>> {
        let name: Option<String> = sqlx::query_scalar(
            "SELECT COALESCE(NULLIF(name, ''), jid) FROM conversations \
             WHERE account_id = ?1 AND jid = ?2 COLLATE NOCASE AND kind = 'muc' LIMIT 1",
        )
        .bind(account_id)
        .bind(jid)
        .fetch_optional(self.pool())
        .await?;
        Ok(name)
    }

    /// Our own XEP-0421 occupant id in a MUC, if we've learned it yet.
    pub async fn muc_self_occupant(&self, conversation_id: i64) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT muc_self_occupant_id as "occ?: String" FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.occ))
    }

    /// Record our own occupant id for a MUC (idempotent).
    pub async fn set_muc_self_occupant(&self, conversation_id: i64, occupant_id: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET muc_self_occupant_id = ?1 WHERE id = ?2",
            occupant_id,
            conversation_id
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Delete a conversation and its messages/reactions (FK `ON DELETE CASCADE`).
    pub async fn delete_conversation(&self, account_id: i64, jid: &str) -> Result<()> {
        sqlx::query!(
            "DELETE FROM conversations WHERE account_id = ?1 AND jid = ?2",
            account_id,
            jid
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Our stored nick for a MUC by its room JID (for the leave presence).
    pub async fn muc_nick_by_jid(&self, account_id: i64, jid: &str) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT muc_nick as "nick?: String" FROM conversations
               WHERE account_id = ?1 AND jid = ?2"#,
            account_id,
            jid
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.nick))
    }

    /// Stored password for a protected MUC (by conversation id), if any.
    pub async fn muc_password(&self, conversation_id: i64) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT muc_password as "pw?: String" FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.pw))
    }

    /// Persist a MUC password (for re-joining on autojoin/restart).
    pub async fn set_muc_password(&self, account_id: i64, jid: &str, password: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET muc_password = ?3 WHERE account_id = ?1 AND jid = ?2",
            account_id,
            jid,
            password
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// The room's current subject/topic (XEP-0045 §8.1), if we've seen a subject message.
    pub async fn muc_subject(&self, conversation_id: i64) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT muc_subject as "subject?: String" FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.subject))
    }

    /// Persist the room's current subject/topic.
    pub async fn set_muc_subject(&self, conversation_id: i64, subject: &str) -> Result<()> {
        sqlx::query!(
            "UPDATE conversations SET muc_subject = ?2 WHERE id = ?1",
            conversation_id,
            subject
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Our own nickname in a MUC conversation (the resource we joined with), if known.
    pub async fn muc_nick(&self, conversation_id: i64) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT muc_nick as "muc_nick?: String" FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.muc_nick))
    }

    /// Whether a conversation is a **public group**: a MUC that is not both members-only and
    /// non-anonymous (the negation of monocles' `isPrivateAndNonAnonymous`). Used to decide
    /// auto-download policy — remote files from public rooms are not fetched automatically.
    pub async fn is_public_group(&self, conversation_id: i64) -> Result<bool> {
        let row = sqlx::query!(
            r#"SELECT kind as "kind!: String",
                      muc_members_only as "members_only!: i64",
                      muc_non_anonymous as "non_anonymous!: i64"
               FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(match row {
            Some(r) => r.kind == "muc" && !(r.members_only != 0 && r.non_anonymous != 0),
            None => false,
        })
    }

    /// The kind of a conversation (`chat`, `muc`, `muc_pm`), or None if it doesn't exist.
    pub async fn conversation_kind_by_id(&self, conversation_id: i64) -> Result<Option<String>> {
        let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM conversations WHERE id = ?1")
            .bind(conversation_id)
            .fetch_optional(self.pool())
            .await?;
        Ok(kind)
    }

    /// Whether media in a conversation is downloaded without the user asking. Every automatic
    /// download tells the host of the file (usually the sender's server) our IP address and
    /// when we read the chat, so it is only done where the sender is known:
    /// - one-to-one: only when the peer is in our roster;
    /// - group chat: only when it is not public (see [`Self::is_public_group`]);
    /// - private messages from room occupants (`muc_pm`) and anything else: never.
    pub async fn auto_download_allowed(&self, conversation_id: i64) -> Result<bool> {
        let Some(kind) = self.conversation_kind_by_id(conversation_id).await? else {
            return Ok(false);
        };
        match kind.as_str() {
            "chat" => {
                let found: Option<i64> = sqlx::query_scalar(
                    r#"SELECT 1 FROM conversations c
                       JOIN roster r ON r.account_id = c.account_id AND lower(r.jid) = lower(c.jid)
                       WHERE c.id = ?1 LIMIT 1"#,
                )
                .bind(conversation_id)
                .fetch_optional(self.pool())
                .await?;
                Ok(found.is_some())
            }
            "muc" => Ok(!self.is_public_group(conversation_id).await?),
            _ => Ok(false),
        }
    }

    /// Whether we already have a relationship with `jid`: a roster contact, or a 1:1 chat in
    /// which we have sent something. Gates replies that would tell the sender this device is
    /// online, such as an OMEMO2 session heal (mirrors Android's `trustedOrPreviouslyResponded`).
    pub async fn knows_sender(&self, account_id: i64, jid: &str) -> Result<bool> {
        let found: Option<i64> = sqlx::query_scalar(
            r#"SELECT 1 FROM roster WHERE account_id = ?1 AND lower(jid) = lower(?2)
               UNION ALL
               SELECT 1 FROM messages m JOIN conversations c ON c.id = m.conversation_id
               WHERE c.account_id = ?1 AND lower(c.jid) = lower(?2) AND c.kind = 'chat'
                     AND m.direction = 'out'
               LIMIT 1"#,
        )
        .bind(account_id)
        .bind(jid)
        .fetch_optional(self.pool())
        .await?;
        Ok(found.is_some())
    }

    // ---- Encrypted-MUC support (room privacy features + occupant real JIDs) ----

    /// Cache a room's two privacy features (from disco#info). Together they decide whether
    /// OMEMO is possible in the room (members-only + non-anonymous → real JIDs are known).
    pub async fn set_muc_features(
        &self,
        conversation_id: i64,
        members_only: bool,
        non_anonymous: bool,
    ) -> Result<()> {
        let mo = members_only as i64;
        let na = non_anonymous as i64;
        sqlx::query!(
            "UPDATE conversations SET muc_members_only = ?2, muc_non_anonymous = ?3 WHERE id = ?1",
            conversation_id,
            mo,
            na,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// A room's `(members_only, non_anonymous)` features. OMEMO is offered only when both hold.
    pub async fn muc_features(&self, conversation_id: i64) -> Result<(bool, bool)> {
        let row = sqlx::query!(
            r#"SELECT muc_members_only as "mo!: i64", muc_non_anonymous as "na!: i64"
               FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| (r.mo != 0, r.na != 0)).unwrap_or((false, false)))
    }

    /// Whether a room supports OMEMO (private + non-anonymous), by its bare JID.
    pub async fn muc_omemo_capable(&self, account_id: i64, room: &str) -> Result<bool> {
        let row = sqlx::query!(
            r#"SELECT muc_members_only as "mo!: i64", muc_non_anonymous as "na!: i64"
               FROM conversations WHERE account_id = ?1 AND jid = ?2 AND kind = 'muc'"#,
            account_id, room
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| r.mo != 0 && r.na != 0).unwrap_or(false))
    }

    /// Record/refresh a room occupant (from MUC presence or an affiliation-list query).
    /// `real_jid` is the occupant's real bare JID (only present in non-anonymous rooms).
    pub async fn upsert_muc_occupant(
        &self,
        conversation_id: i64,
        nick: &str,
        real_jid: Option<&str>,
        affiliation: Option<&str>,
    ) -> Result<()> {
        // Never let a nick from the wire address an offline-member row.
        if is_member_placeholder(nick) {
            return Ok(());
        }
        self.upsert_muc_occupant_row(conversation_id, nick, real_jid, affiliation).await
    }

    /// An offline room member (from the affiliation lists): keyed by [`member_placeholder`], a
    /// key no occupant nick can take over.
    pub async fn upsert_muc_offline_member(
        &self,
        conversation_id: i64,
        real_bare: &str,
        affiliation: Option<&str>,
    ) -> Result<()> {
        self.upsert_muc_occupant_row(conversation_id, &member_placeholder(real_bare), Some(real_bare), affiliation)
            .await
    }

    async fn upsert_muc_occupant_row(
        &self,
        conversation_id: i64,
        nick: &str,
        real_jid: Option<&str>,
        affiliation: Option<&str>,
    ) -> Result<()> {
        // COALESCE keeps a previously-learned real JID/affiliation if a later presence omits it.
        sqlx::query!(
            r#"INSERT INTO muc_occupants (conversation_id, nick, real_jid, affiliation)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(conversation_id, nick) DO UPDATE SET
                 real_jid = COALESCE(excluded.real_jid, muc_occupants.real_jid),
                 affiliation = COALESCE(excluded.affiliation, muc_occupants.affiliation)"#,
            conversation_id,
            nick,
            real_jid,
            affiliation,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Drop an occupant (left the room — unavailable presence).
    pub async fn remove_muc_occupant(&self, conversation_id: i64, nick: &str) -> Result<()> {
        if is_member_placeholder(nick) {
            return Ok(());
        }
        sqlx::query!(
            "DELETE FROM muc_occupants WHERE conversation_id = ?1 AND nick = ?2",
            conversation_id,
            nick,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// We changed bare `jid`'s affiliation in a room. Present occupants with that real JID
    /// (keyed by nick) take the new affiliation; the nick-less offline-member row is dropped
    /// and only recreated for a member/admin/owner who isn't present, and only in a private,
    /// non-anonymous room — where `configure_room` keeps that roster as OMEMO crypto targets.
    pub async fn set_muc_affiliation_by_jid(&self, conversation_id: i64, jid: &str, affiliation: &str) -> Result<()> {
        sqlx::query(
            r#"DELETE FROM muc_occupants
               WHERE conversation_id = ?1 AND nick = char(1) || 'member:' || real_jid
                 AND real_jid = ?2 COLLATE NOCASE"#,
        )
        .bind(conversation_id)
        .bind(jid)
        .execute(self.pool())
        .await?;
        let present = sqlx::query(
            r#"UPDATE muc_occupants SET affiliation = ?3
               WHERE conversation_id = ?1 AND real_jid = ?2 COLLATE NOCASE"#,
        )
        .bind(conversation_id)
        .bind(jid)
        .bind(affiliation)
        .execute(self.pool())
        .await?
        .rows_affected();
        let is_member = matches!(affiliation, "member" | "admin" | "owner");
        if present == 0 && is_member && !self.is_public_group(conversation_id).await? {
            self.upsert_muc_offline_member(conversation_id, jid, Some(affiliation)).await?;
        }
        Ok(())
    }

    /// Resolve an occupant nick to their real bare JID (for decrypting a groupchat OMEMO message).
    pub async fn muc_occupant_real_jid(
        &self,
        conversation_id: i64,
        nick: &str,
    ) -> Result<Option<String>> {
        if is_member_placeholder(nick) {
            return Ok(None);
        }
        let row = sqlx::query!(
            r#"SELECT real_jid as "real_jid?: String"
               FROM muc_occupants WHERE conversation_id = ?1 AND nick = ?2"#,
            conversation_id,
            nick,
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| r.real_jid))
    }

    /// Distinct real bare JIDs of the room's members (affiliation owner/admin/member), excluding
    /// our own — the OMEMO crypto targets for a group message (matches Android's getCryptoTargets).
    pub async fn muc_member_jids(
        &self,
        conversation_id: i64,
        own_bare: &str,
    ) -> Result<Vec<String>> {
        let rows = sqlx::query!(
            r#"SELECT DISTINCT real_jid as "real_jid!: String"
               FROM muc_occupants
               WHERE conversation_id = ?1
                 AND real_jid IS NOT NULL
                 AND affiliation IN ('owner', 'admin', 'member')"#,
            conversation_id,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| r.real_jid)
            .filter(|j| !j.eq_ignore_ascii_case(own_bare))
            .collect())
    }

    /// Encryption mode ('none'|'omemo2') for a conversation id.
    pub async fn conversation_encryption_by_id(&self, conversation_id: i64) -> Result<Option<String>> {
        let row = sqlx::query!(
            r#"SELECT encryption as "encryption!: String" FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| r.encryption))
    }

    /// (jid, kind) for a conversation id.
    pub async fn conversation_target(&self, conversation_id: i64) -> Result<Option<(String, String)>> {
        let row = sqlx::query!(
            r#"SELECT jid as "jid!: String", kind as "kind!: String"
               FROM conversations WHERE id = ?1"#,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| (r.jid, r.kind)))
    }

    // ---- MAM cursors (XEP-0313) -----------------------------------------

    pub async fn mam_cursor(&self, account_id: i64, archive: &str) -> Result<Option<MamCursor>> {
        let row = sqlx::query_as::<_, MamCursor>(
            r#"SELECT first_id, last_id, complete FROM mam_cursors
               WHERE account_id = ?1 AND archive = ?2"#,
        )
        .bind(account_id)
        .bind(archive)
        .fetch_optional(self.pool())
        .await?;
        Ok(row)
    }

    pub async fn set_mam_cursor(
        &self,
        account_id: i64,
        archive: &str,
        first_id: Option<&str>,
        last_id: Option<&str>,
        complete: bool,
    ) -> Result<()> {
        let c = complete as i64;
        sqlx::query!(
            r#"INSERT INTO mam_cursors (account_id, archive, first_id, last_id, complete)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(account_id, archive) DO UPDATE SET
                 first_id = COALESCE(excluded.first_id, mam_cursors.first_id),
                 last_id  = COALESCE(excluded.last_id,  mam_cursors.last_id),
                 complete = excluded.complete"#,
            account_id, archive, first_id, last_id, c,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Conversation {
    pub id: i64,
    pub jid: String,
    pub kind: String,
    pub name: Option<String>,
    pub encryption: String,
    pub unread: i64,
    pub last_active: Option<String>,
    pub muc_autojoin: bool,
    /// Notification mode: 'all' | 'mentioned' | 'mentions_replies' | 'none'.
    pub notify: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MamCursor {
    pub first_id: Option<String>,
    pub last_id: Option<String>,
    pub complete: bool,
}

#[cfg(test)]
mod sender_auth_tests {
    use super::MAX_PENDING_RETRACTIONS;
    use crate::{Direction, NewMessage, Store};

    fn msg(conv: i64, origin: &str, dir: Direction, occ: Option<&str>) -> NewMessage {
        NewMessage {
            conversation_id: conv,
            stanza_id: None,
            origin_id: Some(origin.into()),
            counterpart: "x@y".into(),
            direction: dir,
            body: Some("hello".into()),
            encryption: "omemo2".into(),
            reply_to: None,
            omemo_fingerprint: Some("fp".into()),
            attachment: None,
            occupant_id: occ.map(str::to_string),
            timestamp: "2026-10-04T00:00:00Z".into(),
            thread: None,
            unstyled: false,
            ephemeral_timer: 0,
        }
    }

    /// Media is fetched automatically only where the sender is known: roster contacts and
    /// private (members-only, non-anonymous) groups - never strangers, public rooms or room PMs.
    #[tokio::test]
    async fn auto_download_only_for_known_senders() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let friend = store.conversation_id(acc, "friend@example.org", "chat").await.unwrap();
        let stranger = store.conversation_id(acc, "stranger@example.net", "chat").await.unwrap();
        store
            .replace_roster_item(
                acc,
                &crate::roster::RosterItem {
                    jid: "Friend@example.org".into(),
                    name: None,
                    subscription: "both".into(),
                    ask: None,
                    groups: None,
                },
            )
            .await
            .unwrap();
        let public = store.upsert_muc(acc, "public@muc.example.org", None, Some("me"), true).await.unwrap();
        let private = store.upsert_muc(acc, "private@muc.example.org", None, Some("me"), true).await.unwrap();
        store.set_muc_features(private, true, true).await.unwrap();
        let pm = store.conversation_id(acc, "private@muc.example.org/alice", "muc_pm").await.unwrap();
        assert!(store.auto_download_allowed(friend).await.unwrap(), "roster contact");
        assert!(!store.auto_download_allowed(stranger).await.unwrap(), "not in roster");
        assert!(!store.auto_download_allowed(public).await.unwrap(), "public group");
        assert!(store.auto_download_allowed(private).await.unwrap(), "private group");
        assert!(!store.auto_download_allowed(pm).await.unwrap(), "room PM");
        assert!(!store.auto_download_allowed(9999).await.unwrap(), "no such conversation");
    }

    /// Heals go only to roster contacts and to people we have written to in a 1:1 chat; a
    /// stranger who merely wrote to us (or shares a room with us) does not count.
    #[tokio::test]
    async fn knows_sender_only_for_contacts_and_people_we_wrote_to() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        store
            .replace_roster_item(
                acc,
                &crate::roster::RosterItem {
                    jid: "Friend@example.org".into(),
                    name: None,
                    subscription: "none".into(),
                    ask: None,
                    groups: None,
                },
            )
            .await
            .unwrap();
        let answered = store.conversation_id(acc, "answered@example.net", "chat").await.unwrap();
        store.insert_message(&msg(answered, "a1", Direction::Out, None)).await.unwrap();
        let stranger = store.conversation_id(acc, "stranger@example.net", "chat").await.unwrap();
        store.insert_message(&msg(stranger, "s1", Direction::In, None)).await.unwrap();
        let room = store.upsert_muc(acc, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        store.insert_message(&msg(room, "r1", Direction::Out, None)).await.unwrap();

        assert!(store.knows_sender(acc, "friend@example.org").await.unwrap(), "roster contact");
        assert!(store.knows_sender(acc, "Answered@example.net").await.unwrap(), "we wrote to them");
        assert!(!store.knows_sender(acc, "stranger@example.net").await.unwrap(), "only wrote to us");
        assert!(!store.knows_sender(acc, "room@muc.example.org").await.unwrap(), "a room is no 1:1 chat");
        assert!(!store.knows_sender(acc, "nobody@example.net").await.unwrap(), "unknown");
    }

    /// A reply in a room is resolved by the room's stanza-id, never by an origin-id; a
    /// retracted message is found as such (a correction of it is dropped).
    #[tokio::test]
    async fn stanza_id_lookup_and_retracted_target() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.upsert_muc(acc, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        let mut m = msg(room, "o1", Direction::Out, None);
        m.stanza_id = Some("s1".into());
        let id = store.insert_message(&m).await.unwrap().unwrap();
        assert_eq!(store.direction_by_stanza_id(room, "s1").await.unwrap().as_deref(), Some("out"));
        assert_eq!(store.direction_by_stanza_id(room, "o1").await.unwrap(), None);
        assert!(!store.retracted_from_sender(room, "o1", "out", None).await.unwrap());
        store.retract_message_id(id).await.unwrap();
        assert!(store.retracted_from_sender(room, "o1", "out", None).await.unwrap());
        assert!(!store.retracted_from_sender(room, "o1", "in", None).await.unwrap(), "other side");
    }

    #[tokio::test]
    async fn muc_display_name_identifies_group_calls() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        store.upsert_muc(acc, "Team@MUC.example.org", Some("Team chat"), Some("me"), true).await.unwrap();
        store.upsert_muc(acc, "plain@muc.example.org", None, Some("me"), true).await.unwrap();
        store.conversation_id(acc, "bob@example.org", "chat").await.unwrap();
        assert_eq!(
            store.muc_display_name(acc, "team@muc.example.org").await.unwrap().as_deref(),
            Some("Team chat"),
            "case-insensitive"
        );
        assert_eq!(
            store.muc_display_name(acc, "plain@muc.example.org").await.unwrap().as_deref(),
            Some("plain@muc.example.org"),
            "unnamed room falls back to its JID"
        );
        assert_eq!(store.muc_display_name(acc, "bob@example.org").await.unwrap(), None, "1:1 contact");
        assert_eq!(store.muc_display_name(acc, "eve@example.org").await.unwrap(), None, "unknown");
    }

    #[tokio::test]
    async fn corrections_and_retractions_only_match_the_sender() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let other = store.conversation_id(acc, "bob@example.org", "chat").await.unwrap();
        let mine = store.insert_message(&msg(room, "m1", Direction::Out, Some("occ-me"))).await.unwrap().unwrap();
        let alice = store.insert_message(&msg(room, "a1", Direction::In, Some("occ-alice"))).await.unwrap().unwrap();

        // Mallory (another occupant) can target neither Alice's nor our message.
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-mallory"), None).await.unwrap(), None);
        assert_eq!(store.find_from_sender(room, "m1", "in", Some("occ-mallory"), None).await.unwrap(), None);
        // Alice can target hers, we can target ours.
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-alice"), None).await.unwrap(), Some(alice));
        assert_eq!(store.find_from_sender(room, "m1", "out", None, None).await.unwrap(), Some(mine));
        // Other conversations never match.
        assert_eq!(store.find_from_sender(other, "a1", "in", None, None).await.unwrap(), None);

        // An encrypted original can only be corrected under its own fingerprint.
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-alice"), Some(None)).await.unwrap(), None);
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-alice"), Some(Some("other"))).await.unwrap(), None);
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-alice"), Some(Some("fp"))).await.unwrap(), Some(alice));

        // Applying a correction takes over its encryption state.
        store.correct_message(alice, "a1", "edited", "none", None).await.unwrap();
        let row = store.message_by_marker(room, "a1").await.unwrap().unwrap();
        assert_eq!(row.body.as_deref(), Some("edited"));
        assert_eq!(row.encryption, "none");
        assert_eq!(row.omemo_fingerprint, None);

        // A plaintext retraction can't delete an encrypted message (fresh one: a2).
        let a2 = store.insert_message(&msg(room, "a2", Direction::In, Some("occ-alice"))).await.unwrap().unwrap();
        assert_eq!(store.find_from_sender(room, "a2", "in", Some("occ-alice"), Some(None)).await.unwrap(), None);
        assert_eq!(store.find_from_sender(room, "a2", "in", Some("occ-alice"), Some(Some("fp"))).await.unwrap(), Some(a2));

        // Retracted messages can't be targeted again.
        assert_eq!(store.retract_message_id(alice).await.unwrap().body.as_deref(), Some("edited"));
        assert_eq!(store.find_from_sender(room, "a1", "in", Some("occ-alice"), None).await.unwrap(), None);
    }

    #[tokio::test]
    async fn moderation_targets_the_room_stanza_id_and_keeps_the_reason() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let other = store.conversation_id(acc, "other@muc.example.org", "muc").await.unwrap();
        let spam = store
            .insert_message(&NewMessage { stanza_id: Some("sid-1".into()), ..msg(room, "s1", Direction::In, None) })
            .await
            .unwrap()
            .unwrap();

        // Only the room-assigned stanza-id matches, and only in that room.
        assert_eq!(store.find_by_stanza_id(room, "s1").await.unwrap(), None);
        assert_eq!(store.find_by_stanza_id(other, "sid-1").await.unwrap(), None);
        assert_eq!(store.find_by_stanza_id(room, "sid-1").await.unwrap(), Some(spam));

        assert_eq!(store.moderate_message_id(spam, Some("Spam")).await.unwrap().body.as_deref(), Some("hello"));
        let row = store.message_by_marker(room, "sid-1").await.unwrap().unwrap();
        assert!(row.retracted && row.moderated);
        assert_eq!(row.moderation_reason.as_deref(), Some("Spam"));
        assert_eq!(row.body, None);
        // A moderated message can't be moderated again.
        assert_eq!(store.find_by_stanza_id(room, "sid-1").await.unwrap(), None);
    }

    #[tokio::test]
    async fn pending_moderations_are_consumed_once() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let other = store.conversation_id(acc, "other@muc.example.org", "muc").await.unwrap();
        store.add_pending_moderation(room, "sid").await.unwrap();
        store.add_pending_moderation(room, "sid").await.unwrap();
        assert!(!store.take_pending_moderation(other, "sid").await.unwrap());
        assert!(store.take_pending_moderation(room, "sid").await.unwrap());
        assert!(!store.take_pending_moderation(room, "sid").await.unwrap());
    }

    #[tokio::test]
    async fn pending_retractions_keep_the_sender_binding() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let chat = store.conversation_id(acc, "peer@example.org", "chat").await.unwrap();
        let other = store.conversation_id(acc, "other@example.org", "chat").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();

        // Plaintext retraction: only an unencrypted message from the same side.
        store.add_pending_retraction(chat, "m1", "in", None, None, false).await.unwrap();
        assert!(!store.take_pending_retraction(other, &["m1"], "in", None, None).await.unwrap());
        assert!(!store.take_pending_retraction(chat, &["m1"], "out", None, None).await.unwrap());
        assert!(!store.take_pending_retraction(chat, &["m1"], "in", None, Some("fp")).await.unwrap());
        assert!(store.take_pending_retraction(chat, &["sid", "m1"], "in", None, None).await.unwrap());
        assert!(!store.take_pending_retraction(chat, &["m1"], "in", None, None).await.unwrap());

        // Encrypted retraction: the message must carry the same fingerprint (or none).
        store.add_pending_retraction(chat, "m2", "in", None, Some("fp"), false).await.unwrap();
        assert!(!store.take_pending_retraction(chat, &["m2"], "in", None, Some("other")).await.unwrap());
        assert!(store.take_pending_retraction(chat, &["m2"], "in", None, Some("fp")).await.unwrap());

        // Bounded per conversation: the oldest pending retractions go first.
        for i in 0..(MAX_PENDING_RETRACTIONS + 5) {
            store.add_pending_retraction(other, &format!("x{i}"), "in", None, None, false).await.unwrap();
        }
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_retractions WHERE conversation_id = ?1")
            .bind(other)
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(kept, MAX_PENDING_RETRACTIONS);
        assert!(!store.take_pending_retraction(other, &["x0"], "in", None, None).await.unwrap());
        let newest = format!("x{}", MAX_PENDING_RETRACTIONS + 4);
        assert!(store.take_pending_retraction(other, &[newest.as_str()], "in", None, None).await.unwrap());

        // Our own message, retracted (encrypted) from another of our devices: any fingerprint.
        store.add_pending_retraction(chat, "m3", "out", None, Some("desktop"), true).await.unwrap();
        assert!(!store.take_pending_retraction(chat, &["m3"], "in", None, Some("phone")).await.unwrap());
        assert!(store.take_pending_retraction(chat, &["m3"], "out", None, Some("phone")).await.unwrap());

        // MUC: the occupant id must match.
        store.add_pending_retraction(room, "s1", "in", Some("occ-a"), None, false).await.unwrap();
        assert!(!store.take_pending_retraction(room, &["s1"], "in", Some("occ-b"), None).await.unwrap());
        assert!(!store.take_pending_retraction(room, &["s1"], "in", None, None).await.unwrap());
        assert!(store.take_pending_retraction(room, &["s1"], "in", Some("occ-a"), None).await.unwrap());

        // Someone else retracting the same id doesn't displace the author's retraction, in
        // either order; the same sender's repeat merges.
        store.add_pending_retraction(room, "s2", "in", Some("occ-evil"), None, false).await.unwrap();
        store.add_pending_retraction(room, "s2", "in", Some("occ-a"), None, false).await.unwrap();
        store.add_pending_retraction(room, "s2", "in", Some("occ-a"), None, false).await.unwrap();
        store.add_pending_retraction(room, "s2", "in", Some("occ-evil"), None, false).await.unwrap();
        assert!(store.take_pending_retraction(room, &["s2"], "in", Some("occ-a"), None).await.unwrap());
        assert!(!store.take_pending_retraction(room, &["s2"], "in", Some("occ-a"), None).await.unwrap());
        assert!(store.take_pending_retraction(room, &["s2"], "in", Some("occ-evil"), None).await.unwrap());
    }

    #[tokio::test]
    async fn affiliation_changes_keep_one_roster_row_per_jid() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        store.set_muc_features(room, true, true).await.unwrap();
        let rows = |conv| {
            let store = store.clone();
            async move {
                let mut v: Vec<(String, Option<String>)> =
                    sqlx::query_as("SELECT nick, affiliation FROM muc_occupants WHERE conversation_id = ?1")
                        .bind(conv)
                        .fetch_all(store.pool())
                        .await
                        .unwrap();
                v.sort();
                v
            }
        };
        // Present as nick "bob": the nick row changes, no extra JID row.
        store.upsert_muc_occupant(room, "bob", Some("bob@x"), Some("member")).await.unwrap();
        store.set_muc_affiliation_by_jid(room, "Bob@x", "admin").await.unwrap();
        assert_eq!(rows(room).await, vec![("bob".into(), Some("admin".into()))]);
        // Offline: a JID row is added, then dropped on ban.
        store.set_muc_affiliation_by_jid(room, "carl@x", "member").await.unwrap();
        assert!(rows(room).await.contains(&(super::member_placeholder("carl@x"), Some("member".into()))));
        store.set_muc_affiliation_by_jid(room, "carl@x", "outcast").await.unwrap();
        assert!(!rows(room).await.iter().any(|(n, _)| n.ends_with("carl@x")));
        // Public (anonymous) room: no offline roster rows at all.
        let public = store.conversation_id(acc, "pub@muc.example.org", "muc").await.unwrap();
        store.set_muc_affiliation_by_jid(public, "dan@x", "member").await.unwrap();
        assert!(rows(public).await.is_empty());
    }

    #[tokio::test]
    async fn recent_messages_of_one_occupant() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let from = |origin: &str, sid: &str, nick: &str, occ: Option<&str>| NewMessage {
            stanza_id: Some(sid.into()),
            counterpart: format!("room@muc.example.org/{nick}"),
            ..msg(room, origin, Direction::In, occ)
        };
        store.insert_message(&from("1", "s1", "spammer", Some("occ-s"))).await.unwrap();
        store.insert_message(&from("2", "s2", "renamed", Some("occ-s"))).await.unwrap();
        store.insert_message(&from("3", "s3", "alice", Some("occ-a"))).await.unwrap();
        store.insert_message(&from("4", "s4", "anon", None)).await.unwrap();
        // Our own message never counts.
        store
            .insert_message(&NewMessage { stanza_id: Some("s5".into()), ..msg(room, "5", Direction::Out, Some("occ-s")) })
            .await
            .unwrap();

        let mut by_occ = store.recent_room_stanza_ids_from(room, Some("occ-s"), "room@muc.example.org/renamed", 10).await.unwrap();
        by_occ.sort();
        assert_eq!(by_occ, vec!["s1", "s2"]);
        // Without an occupant-id: by occupant JID only.
        let by_nick = store.recent_room_stanza_ids_from(room, None, "room@muc.example.org/anon", 10).await.unwrap();
        assert_eq!(by_nick, vec!["s4"]);
        assert_eq!(store.recent_room_stanza_ids_from(room, Some("occ-s"), "x", 1).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn receipts_only_touch_our_messages_in_that_conversation() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let bob = store.conversation_id(acc, "bob@example.org", "chat").await.unwrap();
        let eve = store.conversation_id(acc, "eve@example.org", "chat").await.unwrap();
        store.insert_message(&msg(bob, "out1", Direction::Out, None)).await.unwrap();
        store.insert_message(&msg(bob, "in1", Direction::In, None)).await.unwrap();

        assert!(!store.mark_outgoing_state(eve, "out1", "displayed").await.unwrap());
        assert!(!store.mark_outgoing_state(bob, "in1", "displayed").await.unwrap());
        assert!(store.mark_outgoing_state(bob, "out1", "displayed").await.unwrap());
        // No downgrade from displayed to received.
        assert!(!store.mark_outgoing_state(bob, "out1", "received").await.unwrap());
    }

    /// Another occupant can't hide a message by storing one under its origin-id first.
    #[tokio::test]
    async fn origin_id_dedup_is_per_sender() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let from = |nick: &str, occ: Option<&str>| NewMessage {
            counterpart: format!("room@muc.example.org/{nick}"),
            ..msg(room, "same-origin", Direction::In, occ)
        };
        assert!(store.insert_message(&from("mallory", Some("occ-m"))).await.unwrap().is_some());
        // the real message (other occupant id) is stored, not dropped as a duplicate
        assert!(store.insert_message(&from("alice", Some("occ-a"))).await.unwrap().is_some());
        // without occupant ids the occupant address decides
        assert!(store.insert_message(&from("bob", None)).await.unwrap().is_some());
        // the same message again (e.g. live + MAM) still is a duplicate
        assert!(store.insert_message(&from("alice", Some("occ-a"))).await.unwrap().is_none());
        assert!(store.insert_message(&from("bob", None)).await.unwrap().is_none());
        // in a 1:1 chat only the peer writes: any incoming copy is the same message
        let chat = store.conversation_id(acc, "peer@example.org", "chat").await.unwrap();
        let a = NewMessage { counterpart: "peer@example.org/phone".into(), ..msg(chat, "o1", Direction::In, None) };
        let b = NewMessage { counterpart: "peer@example.org/laptop".into(), ..msg(chat, "o1", Direction::In, None) };
        assert!(store.insert_message(&a).await.unwrap().is_some());
        assert!(store.insert_message(&b).await.unwrap().is_none());
    }

    /// A correction names our message by the id it was sent with, not by the room's stanza-id.
    #[tokio::test]
    async fn correction_wire_id_prefers_the_sent_id() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let no_origin = |sid: &str| NewMessage {
            origin_id: None,
            stanza_id: Some(sid.into()),
            ..msg(room, "unused", Direction::Out, Some("occ-me"))
        };
        // sent from the phone in a room that keeps ids: no origin-id, the stanza `id` was kept
        let a = store.insert_message(&no_origin("s1")).await.unwrap().unwrap();
        store.set_remote_id(a, "phone-1").await.unwrap();
        assert_eq!(store.correction_wire_id(room, "s1").await.unwrap().as_deref(), Some("phone-1"));
        // with an origin-id, that one
        store.insert_message(&NewMessage { stanza_id: Some("s2".into()), ..msg(room, "o2", Direction::Out, None) })
            .await.unwrap().unwrap();
        assert_eq!(store.correction_wire_id(room, "s2").await.unwrap().as_deref(), Some("o2"));
        assert_eq!(store.correction_wire_id(room, "o2").await.unwrap().as_deref(), Some("o2"));
        // only the room's stanza-id known: that one, as a last resort
        store.insert_message(&no_origin("s3")).await.unwrap().unwrap();
        assert_eq!(store.correction_wire_id(room, "s3").await.unwrap().as_deref(), Some("s3"));
        // never someone else's message
        store.insert_message(&NewMessage { stanza_id: Some("s4".into()), ..msg(room, "o4", Direction::In, Some("occ-a")) })
            .await.unwrap().unwrap();
        assert_eq!(store.correction_wire_id(room, "s4").await.unwrap(), None);
    }

    #[tokio::test]
    async fn media_url_in_use_ignores_retracted_rows() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let a = store.conversation_id(acc, "a@example.org", "chat").await.unwrap();
        let b = store.conversation_id(acc, "b@example.org", "chat").await.unwrap();
        let url = "https://up.example.org/x/cat.jpg";
        let ma = store
            .insert_message(&NewMessage { body: Some(url.into()), ..msg(a, "m1", Direction::In, None) })
            .await
            .unwrap()
            .unwrap();
        let mb = store
            .insert_message(&NewMessage { body: Some("caption".into()), ..msg(b, "m2", Direction::In, None) })
            .await
            .unwrap()
            .unwrap();
        store.set_attachment(mb, &format!(r#"{{"url":"{url}","mime":"image/jpeg"}}"#)).await.unwrap();
        store.retract_message_id(ma).await.unwrap();
        // still used by the other chat's attachment
        assert!(store.media_url_in_use(url).await.unwrap());
        let gone = store.retract_message_id(mb).await.unwrap();
        assert!(gone.attachment.as_deref().unwrap().contains(url));
        assert!(!store.media_url_in_use(url).await.unwrap());
    }

    /// A conversation created by an incoming stanza is hidden until it holds a message.
    #[tokio::test]
    async fn incoming_conversation_is_pending_until_a_message() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let conv = store.conversation_id_incoming(acc, "stranger@example.org", "chat").await.unwrap();
        assert!(store.conversations(acc).await.unwrap().is_empty());
        store.insert_message(&msg(conv, "m1", Direction::In, None)).await.unwrap();
        assert_eq!(store.conversations(acc).await.unwrap().len(), 1);
        // opening a chat ourselves shows it right away
        let other = store.conversation_id_incoming(acc, "other@example.org", "chat").await.unwrap();
        assert_eq!(store.conversation_id(acc, "other@example.org", "chat").await.unwrap(), other);
        assert_eq!(store.conversations(acc).await.unwrap().len(), 2);
    }

    /// An occupant whose nick is a member's bare JID doesn't touch that member's row.
    #[tokio::test]
    async fn nick_cannot_take_over_an_offline_member() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        store.upsert_muc_offline_member(room, "alice@example.org", Some("member")).await.unwrap();
        store
            .upsert_muc_occupant(room, "alice@example.org", Some("mallory@example.org"), Some("none"))
            .await
            .unwrap();
        store.remove_muc_occupant(room, "alice@example.org").await.unwrap();
        let members = store.muc_member_jids(room, "me@example.org").await.unwrap();
        assert_eq!(members, vec!["alice@example.org".to_string()]);
        assert_eq!(store.muc_occupant_real_jid(room, "alice@example.org").await.unwrap(), None);
        // nicks shaped like the placeholder key are refused outright
        store
            .upsert_muc_occupant(room, &super::member_placeholder("alice@example.org"), Some("mallory@example.org"), None)
            .await
            .unwrap();
        assert_eq!(store.muc_member_jids(room, "me@example.org").await.unwrap(), vec!["alice@example.org".to_string()]);
    }

    /// A correction's room stanza-id leads to the message, and moderation targets all versions.
    #[tokio::test]
    async fn correction_stanza_ids_are_versions_of_the_message() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.conversation_id(acc, "room@muc.example.org", "muc").await.unwrap();
        let mid = store
            .insert_message(&NewMessage { stanza_id: Some("s-orig".into()), ..msg(room, "o1", Direction::In, Some("occ")) })
            .await
            .unwrap()
            .unwrap();
        store.add_message_version(mid, "s-edit").await.unwrap();
        assert_eq!(store.find_by_stanza_id(room, "s-edit").await.unwrap(), Some(mid));
        assert_eq!(store.message_stanza_ids(mid).await.unwrap(), vec!["s-orig".to_string(), "s-edit".to_string()]);
    }

    /// Joining a room whose JID had only sent us a bodyless stanza makes it visible.
    #[tokio::test]
    async fn joining_clears_pending() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        store.conversation_id_incoming(acc, "room@muc.example.org", "chat").await.unwrap();
        assert!(store.conversations(acc).await.unwrap().is_empty());
        store.upsert_muc(acc, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        let list = store.conversations(acc).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].kind, "muc");
    }

    /// An unproven archive copy of our own room message (incoming, from our nick) is not shown
    /// a second time; the same origin-id from someone else is a message of its own.
    #[tokio::test]
    async fn own_room_echo_from_the_archive_is_a_duplicate() {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account("me@example.org").await.unwrap();
        let room = store.upsert_muc(acc, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        let ours = NewMessage { counterpart: "room@muc.example.org".into(), ..msg(room, "o1", Direction::Out, None) };
        assert!(store.insert_message(&ours).await.unwrap().is_some());
        let echo = NewMessage { counterpart: "room@muc.example.org/me".into(), ..msg(room, "o1", Direction::In, None) };
        assert!(store.insert_message(&echo).await.unwrap().is_none());
        let other = NewMessage { counterpart: "room@muc.example.org/eve".into(), ..msg(room, "o1", Direction::In, None) };
        assert!(store.insert_message(&other).await.unwrap().is_some());
    }
}
