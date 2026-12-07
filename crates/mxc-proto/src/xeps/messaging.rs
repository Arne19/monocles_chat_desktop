//! Messaging: outgoing/incoming `<message>` handling across the Phase-1 XEP set.
//!
//! Wires: bodies, XEP-0085 chat states, XEP-0184 receipts, XEP-0333 markers,
//! XEP-0359 origin/stanza ids, XEP-0444 reactions, XEP-0461 replies, XEP-0308
//! corrections, XEP-0424 retraction, XEP-0280 carbons, XEP-0313 MAM unwrap,
//! XEP-0203 delayed delivery. The OMEMO2 path (PHASE 2) hands the SCE plaintext to
//! `mxc-omemo` before send and decrypts on receive.

use async_channel::Sender;
use minidom::Element;

use mxc_store::messages::{Direction, NewMessage};
use mxc_store::Store;

use mxc_omemo::sce::Envelope;

use crate::client::{AccountConfig, Writer};
use crate::command::Encryption;
use crate::event::Event;
use crate::xeps::carbons::{self, CarbonKind};
use crate::xeps::omemo;
use crate::xeps::roster::new_id;

const NS_CLIENT: &str = "jabber:client";
const NS_RECEIPTS: &str = "urn:xmpp:receipts";
const NS_MARKERS: &str = "urn:xmpp:chat-markers:0";
const NS_CHATSTATES: &str = "http://jabber.org/protocol/chatstates";
const NS_SID: &str = "urn:xmpp:sid:0";
const NS_REACTIONS: &str = "urn:xmpp:reactions:0";
const NS_REPLY: &str = "urn:xmpp:reply:0";
const NS_CORRECT: &str = "urn:xmpp:message-correct:0";
const NS_RETRACT: &str = "urn:xmpp:message-retract:1";
const NS_FALLBACK: &str = "urn:xmpp:fallback:0";
const NS_OOB: &str = "jabber:x:oob";
/// XEP-0447 Stateless File Sharing. monocles Android describes every file of a message with one
/// `<file-sharing/>` element — this is how a message carrying SEVERAL files arrives, since the
/// body URLs and `<x oob>` only ever describe the first one.
const NS_SFS: &str = "urn:xmpp:sfs:0";
/// XEP-0446 file metadata (name/media-type/size/dimensions), inside `<file-sharing/>`.
const NS_FILE_META: &str = "urn:xmpp:file:metadata:0";
/// The media type of a WebXDC app archive (`.xdc`).
const WEBXDC_MIME: &str = "application/webxdc+zip";
/// XEP-0103 URL address — the source form Android uses (`<url-data target='…'/>`).
const NS_URL_DATA: &str = "http://jabber.org/protocol/url-data";
const NS_MAM: &str = "urn:xmpp:mam:2";
const NS_DELAY: &str = "urn:xmpp:delay";
const NS_FORWARD: &str = "urn:xmpp:forward:0";

// ============================ outgoing =====================================

pub async fn send_message(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    body: &str,
    encryption: Encryption,
    reply_to: Option<String>,
    online: bool,
    id: Option<String>,
) -> anyhow::Result<()> {
    // Reuse the UI-chosen id when present so the persist below dedups against the row the UI
    // already stored + rendered (otherwise generate one for non-UI callers).
    let origin_id = id.unwrap_or_else(|| new_id("msg"));

    // Build + send the stanza only when connected. Offline we still persist the message and
    // mark it 'pending' so the outbox flushes it on reconnect (and so encryption happens then,
    // when the OMEMO session/bundles are reachable — never on a cold offline send).
    if online {
        send_text_stanza(w, store, cfg, to, body, encryption, &reply_to, &origin_id, &[]).await?;
    }

    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let conv_kind = match kind.as_deref() {
        Some("muc") => "muc",
        Some("muc_pm") => "muc_pm",
        _ => "chat",
    };
    let conv = store.conversation_id(cfg.account_id, to, conv_kind).await?;
    let now = crate::xeps::rfc3339_now();
    persist_and_emit(
        store, cfg, events, conv,
        NewMessage {
            conversation_id: conv,
            stanza_id: None,
            origin_id: Some(origin_id.clone()),
            counterpart: to.to_string(),
            direction: Direction::Out,
            body: Some(body.to_string()),
            encryption: enc_str(encryption).into(),
            reply_to,
            omemo_fingerprint: None,
            attachment: None,
            occupant_id: None,
            timestamp: now,
            thread: None,
            unstyled: false,
            ephemeral_timer: store.conversation_ephemeral_timer(conv).await.unwrap_or(0),
        },
        false,
        /*live=*/ true,
        /*mentioned=*/ false,
        /*reply_to_me=*/ false,
    ).await?;

    // Reflect delivery state in the footer. Online: 'sent' (so the offline outbox won't later
    // re-send it). Offline: 'pending' ("sending…") until the outbox flushes it on reconnect.
    let state = if online { "sent" } else { "pending" };
    store.set_message_state(&origin_id, state).await?;
    let _ = events
        .send(Event::MessageState { marker_id: origin_id, state: state.into() })
        .await;
    Ok(())
}

/// Build + send a 1:1/MUC text message stanza (no local persistence). Shared by the live
/// send path and the offline-outbox flush, so both produce byte-identical stanzas (same
/// `origin_id`, so delivery receipts still match the stored message).
async fn send_text_stanza(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    body: &str,
    encryption: Encryption,
    reply_to: &Option<String>,
    origin_id: &str,
    file_payloads: &[Element],
) -> anyhow::Result<()> {
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    // A 'muc_pm' chat sends to the full occupant JID (room@host/nick) as a private message.
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };

    let mut msg = Element::builder("message", NS_CLIENT)
        .attr(crate::ncname("to"), to)
        .attr(crate::ncname("type"), msg_type)
        .attr(crate::ncname("id"), origin_id)
        .append(Element::builder("origin-id", NS_SID).attr(crate::ncname("id"), origin_id).build());

    // Mark MUC private messages so the recipient treats them as such (XEP-0045 §7.5).
    if is_muc_pm {
        msg = msg.append(Element::builder("x", NS_MUC_USER).build());
    }

    // Receipts/markers are 1:1 semantics; skip for groupchat (PMs keep them).
    if !is_muc {
        msg = msg
            .append(Element::builder("request", NS_RECEIPTS).build())
            .append(Element::builder("markable", NS_MARKERS).build());
    }

    // A file message's payloads — the <x xmlns='jabber:x:oob'><url>, the <fallback> spans that
    // mark the URLs inside the body, and (for several files) one <file-sharing/> per file — go
    // on the outer stanza for plaintext and INSIDE the SCE envelope for OMEMO2, so that for an
    // encrypted chat the file names, sizes and the aesgcm URLs (whose fragment is the key) are
    // never readable by the server. See build_file_oob / build_multi_file_payloads.
    // Disappearing messages: the chat's timer rides on every message - next to the body, so
    // inside the SCE envelope for OMEMO2 - and the server is asked not to archive it.
    let timer = store.conversation_ephemeral_timer_by_jid(cfg.account_id, to).await.unwrap_or(0);
    let mut payloads: Vec<Element> = file_payloads.to_vec();
    if timer > 0 {
        payloads.push(ephemeral_element(timer));
        msg = msg.append(Element::builder("no-permanent-store", NS_HINTS).build());
    }
    let file_oob: &[Element] = &payloads;
    match encryption {
        Encryption::None => {
            if let Some(rid) = reply_to {
                msg = msg.append(Element::builder("reply", NS_REPLY).attr(crate::ncname("id"), rid).attr(crate::ncname("to"), to).build());
            }
            msg = msg.append(Element::builder("body", NS_CLIENT).append(body).build());
            for el in file_oob {
                msg = msg.append(el.clone());
            }
        }
        Encryption::Omemo2 => {
            // Body (and reply) live INSIDE the SCE envelope; the outer stanza carries only
            // the <encrypted> element, the EME hint, a store hint, and a fallback body.
            let mut extra = match reply_to {
                Some(rid) => format!("<reply xmlns='{NS_REPLY}' id='{rid}' to='{to}'/>"),
                None => String::new(),
            };
            for el in file_oob {
                extra.push_str(&String::from(el));
            }
            let env = Envelope::new(body, cfg.bare(), to, Some(crate::xeps::rfc3339_now()), &extra);
            // Payload context binding (§5.4.2) uses the SCE <to>: the counterpart (1:1) or room
            // JID (MUC). A MUC private message's <to> is an occupant full JID with no canonical
            // bare form, so bind None — the receiver does the same (see check_sce_binding below).
            let binding_to = if is_muc_pm { None } else { Some(to) };
            let encrypted = encrypt_envelope(w, store, cfg, to, is_muc, binding_to, env.to_xml().as_bytes()).await?;
            msg = msg
                .append(encrypted)
                .append(omemo::eme_hint())
                .append(Element::builder("store", "urn:xmpp:hints").build())
                .append(
                    Element::builder("body", NS_CLIENT)
                        .append("This message is PQ OMEMO2 encrypted.")
                        .build(),
                );
        }
    }

    w.send(msg.build())
}

/// Encrypt an SCE envelope for a conversation, choosing the recipient set by kind: a 1:1 chat
/// encrypts to the single counterpart (`to`); an encrypted MUC encrypts to every room member's
/// real bare JID (XEP-0045 + OMEMO, like monocles Android's getCryptoTargets). Our own other
/// devices are always included by `omemo::encrypt_for_recipients`.
async fn encrypt_envelope(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    is_muc: bool,
    binding_to: Option<&str>,
    envelope_xml: &[u8],
) -> anyhow::Result<Element> {
    if is_muc {
        let conv = store.conversation_id(cfg.account_id, to, "muc").await?;
        let members = store.muc_member_jids(conv, cfg.bare()).await?;
        if members.is_empty() {
            anyhow::bail!("no known members to encrypt to in {to} (room not joined or anonymous)");
        }
        omemo::encrypt_for_recipients(w, store, cfg, &members, binding_to, envelope_xml).await
    } else {
        omemo::encrypt_for_recipients(w, store, cfg, &[to.to_string()], binding_to, envelope_xml)
            .await
    }
}

/// Flush the offline outbox: (re)send every message queued while disconnected, oldest first,
/// updating each to 'sent' as it goes. A message that still fails is left pending to retry on
/// the next reconnect. Call this once a connection comes online.
pub async fn flush_outbox(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
) -> anyhow::Result<()> {
    let pending = store.pending_messages(cfg.account_id).await?;
    if pending.is_empty() {
        return Ok(());
    }
    tracing::info!(count = pending.len(), "flushing offline outbox");
    for m in pending {
        let encryption = if m.encryption == "omemo2" { Encryption::Omemo2 } else { Encryption::None };
        if let Err(e) =
            send_text_stanza(w, store, cfg, &m.to, &m.body, encryption, &m.reply_to, &m.origin_id, &[]).await
        {
            tracing::warn!(error = %e, to = %m.to, "outbox: send failed, keeping pending");
            continue;
        }
        store.set_message_state(&m.origin_id, "sent").await?;
        let _ = events
            .send(Event::MessageState { marker_id: m.origin_id, state: "sent".into() })
            .await;
    }
    Ok(())
}

const NS_HINTS: &str = "urn:xmpp:hints";
/// Disappearing messages, as monocles Android.
const NS_EPHEMERAL: &str = "urn:xmpp:ephemeral:0";
const NS_MUC_USER: &str = "http://jabber.org/protocol/muc#user";
const NS_ATTENTION: &str = "urn:xmpp:attention:0";
const NS_OCCUPANT: &str = "urn:xmpp:occupant-id:0";

/// Whether `s` is composed only of emoji shortcodes (`:name:`) and whitespace — i.e. it carries
/// no real text, so a message that also has one sticker image should render as just that sticker.
fn is_shortcode_only(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return true;
    }
    t.split_whitespace().all(|tok| {
        tok.len() >= 2
            && tok.starts_with(':')
            && tok.ends_with(':')
            && tok[1..tok.len() - 1].chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '+'))
    })
}

/// Is the conversation with `to` OMEMO2-encrypted?
async fn is_omemo(store: &Store, cfg: &AccountConfig, to: &str) -> bool {
    matches!(
        store.conversation_encryption(cfg.account_id, to).await.ok().flatten().as_deref(),
        Some("omemo2")
    )
}

/// Send metadata element(s) — chat-state, marker, receipt, reaction, correction,
/// retraction. When the conversation is OMEMO2-encrypted, the elements are wrapped in an
/// SCE envelope and encrypted (proto-XEP §4.6: ALL per-conversation metadata lives inside
/// the encryption, never on the outer stanza); otherwise they ride a plaintext message.
async fn send_meta(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    elements: Vec<Element>,
    archive: bool,
) -> anyhow::Result<()> {
    let hint = if archive { "store" } else { "no-store" };
    // Metadata for a room (correction/retraction/etc.) is a `groupchat` message addressed to
    // the room; a 1:1 (or MUC private message) is a `chat` to the counterpart.
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };
    if is_omemo(store, cfg, to).await {
        let content: String = elements.iter().map(String::from).collect();
        let env = Envelope::with_content(&content, cfg.bare(), to, Some(crate::xeps::rfc3339_now()));
        let binding_to = if is_muc_pm { None } else { Some(to) };
        let encrypted = encrypt_envelope(w, store, cfg, to, is_muc, binding_to, env.to_xml().as_bytes()).await?;
        let msg = Element::builder("message", NS_CLIENT)
            .attr(crate::ncname("to"), to)
            .attr(crate::ncname("type"), msg_type)
            .append(encrypted)
            .append(omemo::eme_hint())
            .append(Element::builder(hint, NS_HINTS).build())
            .build();
        w.send(msg)
    } else {
        let mut msg = Element::builder("message", NS_CLIENT)
            .attr(crate::ncname("to"), to)
            .attr(crate::ncname("type"), msg_type)
            .append(Element::builder(hint, NS_HINTS).build());
        for el in elements {
            msg = msg.append(el);
        }
        w.send(msg.build())
    }
}

pub async fn send_chat_state(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    state: &str,
) -> anyhow::Result<()> {
    let el = Element::builder(state, NS_CHATSTATES).build();
    send_meta(w, store, cfg, to, vec![el], false).await
}

pub async fn send_read_marker(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    stanza_id: &str,
) -> anyhow::Result<()> {
    let el = Element::builder("displayed", NS_MARKERS).attr(crate::ncname("id"), stanza_id).build();
    send_meta(w, store, cfg, to, vec![el], false).await
}

/// Send a XEP-0444 `<reactions>` stanza referencing `ref_id` with the full emoji set. Group
/// chats use a plaintext `type="groupchat"` message to the room (reactions are reflected back
/// by the MUC); 1:1 chats go through [`send_meta`] (encrypted when the chat is OMEMO2).
async fn send_reaction_stanza(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    is_muc: bool,
    ref_id: &str,
    emojis: &[String],
) -> anyhow::Result<()> {
    if is_muc {
        // In an encrypted room, the reaction (like all metadata) is wrapped in SCE and
        // encrypted to the members; send_meta handles the groupchat type + encryption.
        if is_omemo(store, cfg, to).await {
            return send_meta(w, store, cfg, to, vec![reactions_element(ref_id, emojis)], true).await;
        }
        let msg = Element::builder("message", NS_CLIENT)
            .attr(crate::ncname("to"), to)
            .attr(crate::ncname("type"), "groupchat")
            .attr(crate::ncname("id"), new_id("rx"))
            .append(reactions_element(ref_id, emojis))
            .append(Element::builder("store", NS_HINTS).build())
            .build();
        w.send(msg)
    } else {
        send_meta(w, store, cfg, to, vec![reactions_element(ref_id, emojis)], true).await
    }
}

fn reactions_element(target_id: &str, emojis: &[String]) -> Element {
    let mut r = Element::builder("reactions", NS_REACTIONS).attr(crate::ncname("id"), target_id);
    for e in emojis {
        r = r.append(Element::builder("reaction", NS_REACTIONS).append(e.as_str()).build());
    }
    r.build()
}

/// XEP-0444: react to a message. Toggles a single emoji (clears it if we already set it),
/// sends the full replacement set (encrypted when the chat is OMEMO2), and updates our
/// local copy + UI so the chip appears immediately.
pub async fn react(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    target_id: &str,
    emojis: &[String],
) -> anyhow::Result<()> {
    let is_muc = store.conversation_kind(cfg.account_id, to).await?.as_deref() == Some("muc");
    let kind = if is_muc { "muc" } else { "chat" };
    let conv = store.conversation_id(cfg.account_id, to, kind).await?;
    let target = store.message_by_marker(conv, target_id).await?;

    // XEP-0444 §5: the reaction references the MUC-assigned stanza-id in a group chat, and
    // the origin-id (our marker) in a 1:1 chat.
    let ref_id = match (&target, is_muc) {
        (Some(t), true) => t.stanza_id.clone().unwrap_or_else(|| target_id.to_string()),
        _ => target_id.to_string(),
    };

    let Some(target) = target else {
        // We don't have the message locally — just emit the picked reaction(s).
        return send_reaction_stanza(w, store, cfg, to, is_muc, &ref_id, emojis).await;
    };

    // The key our own reactions are stored under: in a MUC, our XEP-0421 occupant id (so the
    // reflected copy folds onto the same key); in 1:1, our bare JID. Fall back to the bare
    // JID if we don't know our occupant id yet.
    let reactor_key = if is_muc {
        store.muc_self_occupant(conv).await?.unwrap_or_else(|| cfg.bare().to_string())
    } else {
        cfg.bare().to_string()
    };

    // Toggle each picked emoji within our current reaction set so multiple reactions can
    // coexist (re-picking one removes it). XEP-0444 is replace-semantics, so we then send
    // the full updated set.
    let mut desired = store.reactions_of(target.id, &reactor_key).await?;
    for e in emojis {
        if let Some(pos) = desired.iter().position(|x| x == e) {
            desired.remove(pos);
        } else {
            desired.push(e.clone());
        }
    }

    send_reaction_stanza(w, store, cfg, to, is_muc, &ref_id, &desired).await?;
    store.set_reactions(target.id, &reactor_key, Some("You"), &desired).await?;
    let tallies = store.reactions(target.id).await?;
    let _ = events
        .send(Event::ReactionsUpdated {
            account_id: cfg.account_id,
            conversation_id: conv,
            message_id: target.id,
            tallies,
        })
        .await;
    Ok(())
}

/// XEP-0308: correct a message (encrypted when the chat is OMEMO2) + update our copy.
pub async fn send_correction(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    target_id: &str,
    new_body: &str,
    conversation_id: i64,
) -> anyhow::Result<()> {
    // In a group chat, others can only match a correction to its author by occupant id; in a
    // room without them it would show up as a new message (Conversations 9b77fa682).
    if store.conversation_kind(cfg.account_id, to).await.ok().flatten().as_deref() == Some("muc")
        && !super::muc::occupant_id_supported(cfg.account_id, to)
    {
        anyhow::bail!("This group doesn't support editing messages (no occupant ids)");
    }
    // Named by the id it was sent with (XEP-0308), which is what other clients match; the UI's
    // marker may be the room's stanza-id, which Conversations doesn't (see correction_wire_id).
    let wire_id = store
        .correction_wire_id(conversation_id, target_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| target_id.to_string());
    let replace = Element::builder("replace", NS_CORRECT).attr(crate::ncname("id"), &wire_id).build();
    let body = Element::builder("body", NS_CLIENT).append(new_body).build();
    send_meta(w, store, cfg, to, vec![replace, body], true).await?;

    if let Some(mid) = store.apply_correction(conversation_id, target_id, new_body).await? {
        if let Some(row) = fetch_row(store, conversation_id, mid).await {
            let _ = events.send(Event::MessageEdited {
                account_id: cfg.account_id, conversation_id, message: row,
            }).await;
        }
    }
    Ok(())
}

/// XEP-0424: retract a message (encrypted when the chat is OMEMO2) + tombstone our copy.
pub async fn send_retraction(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    target_id: &str,
    conversation_id: i64,
) -> anyhow::Result<()> {
    let retract = Element::builder("retract", NS_RETRACT).attr(crate::ncname("id"), target_id).build();
    let fallback = Element::builder("fallback", NS_FALLBACK).attr(crate::ncname("for"), NS_RETRACT).build();
    let body = Element::builder("body", NS_CLIENT).append("[This message was retracted]").build();
    send_meta(w, store, cfg, to, vec![retract, fallback, body], true).await?;

    if let Some((mid, old)) = store.retract_message(conversation_id, target_id).await? {
        let _ = events.send(Event::MessageRetracted {
            account_id: cfg.account_id, conversation_id, message_id: mid, body: old.body, attachment: old.attachment,
        }).await;
    }
    Ok(())
}

/// Encrypt + HTTP-upload a file (aesgcm), then send its `aesgcm://` URL as the message body —
/// OMEMO2-wrapped when the chat is encrypted. An optional `caption` is delivered in the SAME
/// message: the body becomes "caption url", with an `<x xmlns='jabber:x:oob'><url>` element and
/// a `<fallback for='oob'>` marking the URL span — all inside the encrypted SCE envelope for
/// OMEMO2, so the caption is end-to-end encrypted (matches monocles Android's wire format).
pub async fn send_file(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    path: &str,
    caption: Option<&str>,
) -> anyhow::Result<()> {
    let file = prepare_shared_file(path, "file").await?;
    let caption = caption.map(str::trim).filter(|c| !c.is_empty());

    // PQ OMEMO2: uploaded under an opaque name and type, described only inside the encryption
    // by a <file-sharing/> - the same wire format as several files (see send_described_files).
    if is_omemo(store, cfg, to).await {
        let url = crate::xeps::http_upload::upload_shared_file(
            w, cfg, &file.bytes, &file.wire_name, &file.mime, true,
        )
        .await?;
        let described = file.described(&url);
        return send_described_files(w, store, cfg, events, to, vec![described], caption, Encryption::Omemo2)
            .await;
    }

    let url =
        crate::xeps::http_upload::upload_encrypted(w, cfg, &file.bytes, &file.wire_name, &file.mime)
            .await?;
    let encryption = Encryption::None;
    // A file send only reaches here after a successful HTTP upload, i.e. we're online.
    let origin_id = new_id("msg");

    // No caption: byte-identical to the legacy path (body = url, no OOB, no attachment).
    let Some(caption) = caption else {
        send_text_stanza(w, store, cfg, to, &url, encryption, &None, &origin_id, &[]).await?;
        persist_file_message(store, cfg, events, to, &url, None, encryption, &origin_id).await?;
        return Ok(());
    };

    // Caption: wire body = "caption url" with the URL span marked for stripping.
    let wire_body = format!("{caption} {url}");
    let start = caption.chars().count() + 1; // +1 for the separating space
    let end = start + url.chars().count();
    let file = FileWire { url: &url, fallback_span: Some((start, end)) };
    send_text_stanza(w, store, cfg, to, &wire_body, encryption, &None, &origin_id, &build_file_oob(&file)).await?;
    // Stored locally: body = caption, file URL in the attachment column.
    persist_file_message(
        store, cfg, events, to, caption, Some(attachment_json(&url)), encryption, &origin_id,
    )
    .await
}

/// Share SEVERAL files in ONE message (XEP-0447), the way monocles Android does: every file is
/// uploaded (encrypted, `aesgcm://`), the body lists the caption followed by one URL per file,
/// each URL span is marked as a fallback for both `jabber:x:oob` and `urn:xmpp:sfs:0`, and every
/// file gets a `<file-sharing/>` element carrying its own source and metadata.
///
/// For OMEMO2 chats all of that lives inside the SCE envelope — the `<url-data target>` holds the
/// `aesgcm://` URL whose fragment is the file key, so it must never appear on the outer stanza.
///
/// A single path is handed to [`send_file`]: unchanged for unencrypted chats, and in a PQ
/// OMEMO2 chat it comes back here as a message describing one file.
pub async fn send_files(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    paths: &[String],
    caption: Option<&str>,
) -> anyhow::Result<()> {
    let caption = caption.map(str::trim).filter(|c| !c.is_empty());
    match paths {
        [] => return Ok(()),
        [one] => return send_file(w, store, cfg, events, to, one, caption).await,
        _ => {}
    }

    let omemo2 = is_omemo(store, cfg, to).await;
    // Upload first: a failed upload must not leave a half-described message on the wire.
    let mut uploaded: Vec<serde_json::Value> = Vec::with_capacity(paths.len());
    for path in paths {
        let file = prepare_shared_file(path, "file").await?;
        let url = crate::xeps::http_upload::upload_shared_file(
            w, cfg, &file.bytes, &file.wire_name, &file.mime, omemo2,
        )
        .await?;
        uploaded.push(file.described(&url));
    }

    let encryption = if omemo2 { Encryption::Omemo2 } else { Encryption::None };
    send_described_files(w, store, cfg, events, to, uploaded, caption, encryption).await
}

/// One uploaded file as [`send_described_files`] and the `attachment` column take it.
fn described_file(url: &str, name: &str, mime: &str, size: usize) -> serde_json::Value {
    serde_json::json!({ "url": url, "mime": mime, "name": name, "size": size as i64 })
}

/// A file about to be shared in a chat, prepared so that it gives away nothing but itself.
struct SharedFile {
    /// The content to upload: for photos and videos without location and device metadata.
    bytes: Vec<u8>,
    /// The name others see (upload slot, URL, `<file-sharing/>`): random, the extension kept.
    wire_name: String,
    /// The real file name, shown only in the user's own chat.
    local_name: String,
    /// The type, from the content where it can be recognised, else from the name.
    mime: String,
}

impl SharedFile {
    /// [`described_file`] with the random name, plus the real one for the user's own chat (see
    /// [`local_attachment_files`]).
    fn described(&self, url: &str) -> serde_json::Value {
        let mut file = described_file(url, &self.wire_name, &self.mime, self.bytes.len());
        file["local_name"] = serde_json::json!(self.local_name);
        file
    }
}

/// Reads `path` and prepares it for sharing: photos and videos stripped of metadata (see
/// [`strip_for_sharing`]), and a random name in place of the real one, which can say more
/// than meant ("passport Anna.pdf", "IMG_20261113_Berlin.jpg"). Fails rather than send a
/// photo or video whose metadata could not be removed.
async fn prepare_shared_file(path: &str, fallback_name: &str) -> anyhow::Result<SharedFile> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
    let local_name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback_name)
        .to_string();
    let fallback_mime = crate::xeps::http_upload::guess_mime(&local_name).to_string();
    let (bytes, mime) =
        tokio::task::spawn_blocking(move || strip_for_sharing(bytes, &fallback_mime)).await??;
    let wire_name = wire_file_name(safe_extension(&local_name).as_deref());
    Ok(SharedFile { bytes, wire_name, local_name, mime })
}

/// The bytes to share and their type. Photos and videos of a type [`crate::media_strip`] can
/// clean lose their location, device and time metadata; if that fails the file is not sent.
/// Other formats - also images it cannot clean, like HEIC - go out unchanged, as monocles
/// Android sends what it cannot re-encode.
pub(crate) fn strip_for_sharing(data: Vec<u8>, fallback_mime: &str) -> anyhow::Result<(Vec<u8>, String)> {
    use anyhow::Context;
    let mime = crate::media_strip::sniff(&data).unwrap_or(fallback_mime).to_string();
    if crate::media_strip::can_strip(&mime) {
        let stripped = crate::media_strip::strip(&data, &mime).context(
            "Could not remove location and device data from this file. It was not sent",
        )?;
        Ok((stripped, mime))
    } else {
        Ok((data, mime))
    }
}

/// The extension of `name`, lower case, if it is a plain one (at most 5 ASCII letters and
/// digits) - anything else is not worth keeping on the wire.
pub(crate) fn safe_extension(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() || ext.len() > 5 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// A random file name for the wire: 32 hex characters, plus `ext` so that receivers still know
/// the type (in an unencrypted chat that is all they have). Unlike a content hash it does not
/// tell that two shares are the same file.
fn wire_file_name(ext: Option<&str>) -> String {
    let random = crate::xeps::http_upload::opaque_upload_name();
    match ext {
        Some(ext) => format!("{random}.{ext}"),
        None => random,
    }
}

/// The files as the user's own chat stores them: with their real names, which never went out.
fn local_attachment_files(uploaded: &[serde_json::Value]) -> Vec<serde_json::Value> {
    uploaded
        .iter()
        .map(|file| {
            let mut file = file.clone();
            if let Some(obj) = file.as_object_mut() {
                if let Some(local) = obj.remove("local_name") {
                    obj.insert("name".into(), local);
                }
            }
            file
        })
        .collect()
}

/// Send already uploaded `files` as ONE message described by XEP-0447 `<file-sharing/>`
/// elements (see [`send_files`]), and store it like the receive path does: body = caption,
/// every file in the attachment column. Used for several files, and for every file of a PQ OMEMO2
/// chat - whose upload URL has no extension, so the `<file-sharing/>` inside the encryption is
/// the only place a receiver learns the file's type and name.
#[allow(clippy::too_many_arguments)]
async fn send_described_files(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    uploaded: Vec<serde_json::Value>,
    caption: Option<&str>,
    encryption: Encryption,
) -> anyhow::Result<()> {
    let origin_id = new_id("msg");

    let urls: Vec<&str> = uploaded.iter().map(|f| f["url"].as_str().unwrap_or_default()).collect();
    let (wire_body, spans) = build_multi_file_body(caption, &urls);
    let payloads = build_multi_file_payloads(&uploaded, &spans, &origin_id);
    send_text_stanza(w, store, cfg, to, &wire_body, encryption, &None, &origin_id, &payloads)
        .await?;
    // Stored locally as ONE message: body = caption, every file in the attachment column - under
    // its real name, which only the user's own chat knows.
    persist_file_message(
        store,
        cfg,
        events,
        to,
        caption.unwrap_or(""),
        attachment_json_files(&local_attachment_files(&uploaded)),
        encryption,
        &origin_id,
    )
    .await
}

/// The wire body of a multi-file message — the caption (when there is one) followed by every
/// URL on its own line — together with each URL's span. Spans are counted in code points, which
/// is what XEP-0428 specifies and what the receiving side strips.
fn build_multi_file_body(caption: Option<&str>, urls: &[&str]) -> (String, Vec<(usize, usize)>) {
    let mut body = caption.unwrap_or("").to_string();
    let mut spans = Vec::with_capacity(urls.len());
    for url in urls {
        if !body.is_empty() {
            body.push('\n');
        }
        let start = body.chars().count();
        body.push_str(url);
        spans.push((start, body.chars().count()));
    }
    (body, spans)
}

/// The payload elements for a multi-file message: a `<fallback>` per file for each namespace
/// that describes it, and one `<file-sharing/>` per file.
///
/// Deliberately NO `<x xmlns='jabber:x:oob'>`. A single-file message needs it (that is how the
/// receiver learns the body's URL is a file), but here every file already has a `<file-sharing/>`
/// — and monocles Android's parser *overwrites* the first file's metadata with the OOB
/// element's URL-only view whichever order the two arrive in, so adding it would cost the first
/// file its name and size for no gain. Clients that understand neither still see the URLs in
/// the body.
fn build_multi_file_payloads(
    files: &[serde_json::Value],
    spans: &[(usize, usize)],
    origin_id: &str,
) -> Vec<Element> {
    let mut out = Vec::new();
    for (start, end) in spans {
        for ns in [NS_OOB, NS_SFS] {
            out.push(
                Element::builder("fallback", NS_FALLBACK)
                    .attr(crate::ncname("for"), ns)
                    .append(
                        Element::builder("body", NS_FALLBACK)
                            .attr(crate::ncname("start"), start.to_string())
                            .attr(crate::ncname("end"), end.to_string())
                            .build(),
                    )
                    .build(),
            );
        }
    }
    for (i, file) in files.iter().enumerate() {
        // XEP-0447 requires an id per element once a message describes several files; the
        // receiver uses it to line each file up with its own row.
        if let Some(sharing) = file_sharing_element(file, Some(&format!("{origin_id}-{i}"))) {
            out.push(sharing);
        }
    }
    out
}

/// The XEP-0447 `<file-sharing/>` describing one uploaded `file` (`{url, name, mime, size}`):
/// its metadata and its `aesgcm://` source. For an OMEMO2 chat it only ever goes inside the
/// encryption - the source URL's fragment is the file key.
fn file_sharing_element(file: &serde_json::Value, id: Option<&str>) -> Option<Element> {
    let url = file["url"].as_str()?;
    let mut meta = Element::builder("file", NS_FILE_META);
    for (tag, value) in [("name", file["name"].as_str()), ("media-type", file["mime"].as_str())] {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            meta = meta.append(Element::builder(tag, NS_FILE_META).append(value).build());
        }
    }
    if let Some(size) = file["size"].as_i64().filter(|s| *s > 0) {
        meta = meta.append(Element::builder("size", NS_FILE_META).append(size.to_string()).build());
    }
    let mut sharing =
        Element::builder("file-sharing", NS_SFS).attr(crate::ncname("disposition"), "inline");
    if let Some(id) = id {
        sharing = sharing.attr(crate::ncname("id"), id);
    }
    Some(
        sharing
            .append(meta.build())
            .append(
                Element::builder("sources", NS_SFS)
                    .append(
                        Element::builder("url-data", NS_URL_DATA)
                            .attr(crate::ncname("target"), url)
                            .build(),
                    )
                    .build(),
            )
            .build(),
    )
}

/// Persist + emit an outgoing file message and mark it 'sent' (file sends only happen online).
#[allow(clippy::too_many_arguments)]
async fn persist_file_message(
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    body: &str,
    attachment: Option<String>,
    encryption: Encryption,
    origin_id: &str,
) -> anyhow::Result<()> {
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let conv_kind = match kind.as_deref() {
        Some("muc") => "muc",
        Some("muc_pm") => "muc_pm",
        _ => "chat",
    };
    let conv = store.conversation_id(cfg.account_id, to, conv_kind).await?;
    let now = crate::xeps::rfc3339_now();
    persist_and_emit(
        store, cfg, events, conv,
        NewMessage {
            conversation_id: conv,
            stanza_id: None,
            origin_id: Some(origin_id.to_string()),
            counterpart: to.to_string(),
            direction: Direction::Out,
            body: Some(body.to_string()),
            encryption: enc_str(encryption).into(),
            reply_to: None,
            omemo_fingerprint: None,
            attachment,
            occupant_id: None,
            timestamp: now,
            thread: None,
            unstyled: false,
            ephemeral_timer: store.conversation_ephemeral_timer(conv).await.unwrap_or(0),
        },
        false,
        /*live=*/ true,
        /*mentioned=*/ false,
        /*reply_to_me=*/ false,
    ).await?;
    store.set_message_state(origin_id, "sent").await?;
    let _ = events
        .send(Event::MessageState { marker_id: origin_id.to_string(), state: "sent".into() })
        .await;
    Ok(())
}

/// Send a **sticker** as a standalone message (independent of the text input).
///
/// - **Encrypted chat (OMEMO2):** sent as an **encrypted image** — uploaded (XEP-0363, AES-GCM
///   `aesgcm://`) with the URL carried inside the SCE envelope. Never an inline plaintext-fetchable
///   BoB blob.
/// - **Plaintext chat:** sent as a real inline sticker — XEP-0231 Bits of Binary `<data>` plus an
///   XHTML `<img src='cid:…'/>` on the message (large ones, >100 KiB, fall back to a plain upload).
pub async fn send_sticker(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    path: &str,
) -> anyhow::Result<()> {
    // Like any shared file: metadata stripped, a random name on the wire.
    let file = prepare_shared_file(path, "sticker").await?;
    let bytes = &file.bytes;
    let mime = file.mime.as_str();

    // Encrypted chat, or a too-large image → upload (encrypted when OMEMO2) and send the URL.
    if is_omemo(store, cfg, to).await {
        // Like any file in a PQ OMEMO2 chat: opaque upload, described inside the encryption.
        let url = crate::xeps::http_upload::upload_shared_file(
            w, cfg, bytes, &file.wire_name, mime, true,
        )
        .await?;
        let described = file.described(&url);
        return send_described_files(w, store, cfg, events, to, vec![described], None, Encryption::Omemo2)
            .await;
    }
    if bytes.len() > super::bob::MAX_INLINE {
        let url =
            crate::xeps::http_upload::upload_encrypted(w, cfg, bytes, &file.wire_name, mime).await?;
        return send_message(w, store, cfg, events, to, &url, Encryption::None, None, true, None).await;
    }

    // Plaintext chat → a genuine inline sticker (XEP-0231 BoB) carried on the cleartext message.
    let cid_ssp = super::bob::cid_ssp(bytes);
    let cid_uri = format!("cid:{cid_ssp}");
    let _ = super::bob::save(&cid_uri, bytes);

    let origin_id = new_id("msg");
    send_plain_sticker_stanza(w, store, cfg, to, &cid_uri, &cid_ssp, mime, bytes, &origin_id).await?;

    let conv_kind = match store.conversation_kind(cfg.account_id, to).await?.as_deref() {
        Some("muc") => "muc",
        Some("muc_pm") => "muc_pm",
        _ => "chat",
    };
    let conv = store.conversation_id(cfg.account_id, to, conv_kind).await?;
    let now = crate::xeps::rfc3339_now();
    persist_and_emit(
        store, cfg, events, conv,
        NewMessage {
            conversation_id: conv,
            stanza_id: None,
            origin_id: Some(origin_id.clone()),
            counterpart: to.to_string(),
            direction: Direction::Out,
            body: Some(cid_uri),
            encryption: enc_str(Encryption::None).into(),
            reply_to: None,
            omemo_fingerprint: None,
            attachment: None,
            occupant_id: None,
            timestamp: now,
            thread: None,
            unstyled: false,
            ephemeral_timer: store.conversation_ephemeral_timer(conv).await.unwrap_or(0),
        },
        false,
        /*live=*/ true,
        /*mentioned=*/ false,
        /*reply_to_me=*/ false,
    ).await?;
    store.set_message_state(&origin_id, "sent").await?;
    let _ = events
        .send(Event::MessageState { marker_id: origin_id, state: "sent".into() })
        .await;
    Ok(())
}

/// Build + send a **plaintext** inline-BoB sticker stanza (no SCE, no local persistence): a
/// cleartext `<message>` carrying the `<body>` (`cid:` reference), the XHTML `<img src='cid:…'/>`,
/// and the `<data xmlns='urn:xmpp:bob'>` with the bytes.
#[allow(clippy::too_many_arguments)]
async fn send_plain_sticker_stanza(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    cid_uri: &str,
    cid_ssp: &str,
    mime: &str,
    bytes: &[u8],
    origin_id: &str,
) -> anyhow::Result<()> {
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };

    let mut msg = Element::builder("message", NS_CLIENT)
        .attr(crate::ncname("to"), to)
        .attr(crate::ncname("type"), msg_type)
        .attr(crate::ncname("id"), origin_id)
        .append(Element::builder("origin-id", NS_SID).attr(crate::ncname("id"), origin_id).build());
    if is_muc_pm {
        msg = msg.append(Element::builder("x", NS_MUC_USER).build());
    }
    if !is_muc {
        msg = msg
            .append(Element::builder("request", NS_RECEIPTS).build())
            .append(Element::builder("markable", NS_MARKERS).build());
    }
    let timer = store.conversation_ephemeral_timer_by_jid(cfg.account_id, to).await.unwrap_or(0);
    if timer > 0 {
        msg = msg
            .append(ephemeral_element(timer))
            .append(Element::builder("no-permanent-store", NS_HINTS).build());
    }
    msg = msg
        .append(Element::builder("body", NS_CLIENT).append(cid_uri).build())
        .append(super::bob::xhtml_img(cid_uri))
        .append(super::bob::data_element(cid_ssp, mime, bytes))
        .append(Element::builder("store", NS_HINTS).build());
    w.send(msg.build())
}

// ============================ WebXDC =======================================

/// Send a `.xdc` WebXDC app: upload it (encrypted when OMEMO2) and send a file message that
/// carries a fresh `<thread>` — the instance key that subsequent status updates reference.
pub async fn send_webxdc_file(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    path: &str,
) -> anyhow::Result<()> {
    let bytes = tokio::fs::read(path).await.map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
    let filename = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app.xdc")
        .to_string();
    let omemo = is_omemo(store, cfg, to).await;
    // In a PQ OMEMO2 chat the upload service learns neither name nor type of the app; the
    // receiver finds both in the <file-sharing/> inside the encryption (below).
    let url = crate::xeps::http_upload::upload_shared_file(
        w, cfg, &bytes, &filename, WEBXDC_MIME, omemo,
    )
    .await?;
    let thread = new_id("webxdc");
    let encryption = if omemo { Encryption::Omemo2 } else { Encryption::None };
    let origin_id = new_id("msg");

    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };
    let mut msg = Element::builder("message", NS_CLIENT)
        .attr(crate::ncname("to"), to)
        .attr(crate::ncname("type"), msg_type)
        .attr(crate::ncname("id"), &origin_id)
        .append(Element::builder("origin-id", NS_SID).attr(crate::ncname("id"), &origin_id).build());
    if is_muc_pm {
        msg = msg.append(Element::builder("x", NS_MUC_USER).build());
    }
    if !is_muc {
        msg = msg
            .append(Element::builder("request", NS_RECEIPTS).build())
            .append(Element::builder("markable", NS_MARKERS).build());
    }
    let thread_el = super::webxdc::thread_element(&thread);
    match encryption {
        Encryption::None => {
            msg = msg
                .append(Element::builder("body", NS_CLIENT).append(url.as_str()).build())
                .append(thread_el);
        }
        Encryption::Omemo2 => {
            let mut extra = String::from(&thread_el);
            if let Some(sharing) =
                file_sharing_element(&described_file(&url, &filename, WEBXDC_MIME, bytes.len()), None)
            {
                extra.push_str(&String::from(&sharing));
            }
            let env = Envelope::new(&url, cfg.bare(), to, Some(crate::xeps::rfc3339_now()), &extra);
            let binding_to = if is_muc_pm { None } else { Some(to) };
            let encrypted = encrypt_envelope(w, store, cfg, to, is_muc, binding_to, env.to_xml().as_bytes()).await?;
            msg = msg
                .append(encrypted)
                .append(omemo::eme_hint())
                .append(Element::builder("store", NS_HINTS).build())
                .append(Element::builder("body", NS_CLIENT).append("This message is PQ OMEMO2 encrypted.").build());
        }
    }
    w.send(msg.build())?;

    let conv_kind = match kind.as_deref() {
        Some("muc") => "muc",
        Some("muc_pm") => "muc_pm",
        _ => "chat",
    };
    let conv = store.conversation_id(cfg.account_id, to, conv_kind).await?;
    let now = crate::xeps::rfc3339_now();
    persist_and_emit(
        store, cfg, events, conv,
        NewMessage {
            conversation_id: conv,
            stanza_id: None,
            origin_id: Some(origin_id.clone()),
            counterpart: to.to_string(),
            direction: Direction::Out,
            body: Some(url),
            encryption: enc_str(encryption).into(),
            reply_to: None,
            omemo_fingerprint: None,
            attachment: None,
            occupant_id: None,
            timestamp: now,
            thread: Some(thread),
            unstyled: false,
            ephemeral_timer: 0,
        },
        false, /*live=*/ true, /*mentioned=*/ false, /*reply_to_me=*/ false,
    ).await?;
    store.set_message_state(&origin_id, "sent").await?;
    let _ = events.send(Event::MessageState { marker_id: origin_id, state: "sent".into() }).await;
    Ok(())
}

/// Send a WebXDC status update (the app called `sendUpdate`). Stored + echoed to our own view, and
/// sent to the chat (inside the SCE envelope when OMEMO2) tied to the app's `<thread>`.
#[allow(clippy::too_many_arguments)]
pub async fn send_webxdc_update(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    to: &str,
    thread: &str,
    payload: Option<&str>,
    info: Option<&str>,
    document: Option<&str>,
    summary: Option<&str>,
    notify: Option<&str>,
) -> anyhow::Result<()> {
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };
    let x = super::webxdc::build_update_x(payload, document, summary, notify);
    let thread_el = super::webxdc::thread_element(thread);
    let origin_id = new_id("wxdc");

    let mut msg = Element::builder("message", NS_CLIENT)
        .attr(crate::ncname("to"), to)
        .attr(crate::ncname("type"), msg_type)
        .attr(crate::ncname("id"), &origin_id)
        .append(Element::builder("origin-id", NS_SID).attr(crate::ncname("id"), &origin_id).build());
    if is_muc_pm {
        msg = msg.append(Element::builder("x", NS_MUC_USER).build());
    }
    if is_omemo(store, cfg, to).await {
        let extra = format!("{}{}", String::from(&x), String::from(&thread_el));
        let env = Envelope::new(info.unwrap_or(""), cfg.bare(), to, Some(crate::xeps::rfc3339_now()), &extra);
        let binding_to = if is_muc_pm { None } else { Some(to) };
        let encrypted = encrypt_envelope(w, store, cfg, to, is_muc, binding_to, env.to_xml().as_bytes()).await?;
        msg = msg
            .append(encrypted)
            .append(omemo::eme_hint())
            .append(Element::builder("store", NS_HINTS).build())
            .append(Element::builder("body", NS_CLIENT).append("This message is PQ OMEMO2 encrypted.").build());
    } else {
        if let Some(i) = info.filter(|s| !s.is_empty()) {
            msg = msg.append(Element::builder("body", NS_CLIENT).append(i).build());
        }
        msg = msg.append(x).append(thread_el).append(Element::builder("store", NS_HINTS).build());
    }
    w.send(msg.build())?;

    // Record our own update so the local app view sees it immediately (and others' replays match).
    let serial = store
        .insert_webxdc_update(cfg.account_id, thread, Some(&origin_id), Some(cfg.bare()), info, document, summary, payload)
        .await?;
    let _ = events
        .send(Event::WebxdcUpdate { account_id: cfg.account_id, thread: thread.to_string(), serial })
        .await;

    // An update's `info` is shown in the chat (like monocles Android): render our own as an
    // outgoing message now; the reflected carbon/echo dedups against this origin id.
    if let Some(i) = info.filter(|s| !s.is_empty()) {
        let conv_kind = match kind.as_deref() {
            Some("muc") => "muc",
            Some("muc_pm") => "muc_pm",
            _ => "chat",
        };
        let conv = store.conversation_id(cfg.account_id, to, conv_kind).await?;
        let now = crate::xeps::rfc3339_now();
        let encryption = if is_omemo(store, cfg, to).await { Encryption::Omemo2 } else { Encryption::None };
        persist_and_emit(
            store, cfg, events, conv,
            NewMessage {
                conversation_id: conv,
                stanza_id: None,
                origin_id: Some(origin_id.clone()),
                counterpart: to.to_string(),
                direction: Direction::Out,
                body: Some(i.to_string()),
                encryption: enc_str(encryption).into(),
                reply_to: None,
                omemo_fingerprint: None,
                attachment: None,
                occupant_id: None,
                timestamp: now,
                thread: Some(thread.to_string()),
                unstyled: false,
                ephemeral_timer: 0,
            },
            false, /*live=*/ true, /*mentioned=*/ false, /*reply_to_me=*/ false,
        ).await?;
        store.set_message_state(&origin_id, "sent").await?;
        let _ = events.send(Event::MessageState { marker_id: origin_id, state: "sent".into() }).await;
    }
    Ok(())
}

/// Send ephemeral WebXDC realtime data (not stored) for `thread`.
pub async fn send_webxdc_realtime(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    to: &str,
    thread: &str,
    data_b64: &str,
) -> anyhow::Result<()> {
    let kind = store.conversation_kind(cfg.account_id, to).await?;
    let is_muc = kind.as_deref() == Some("muc");
    let is_muc_pm = kind.as_deref() == Some("muc_pm");
    let msg_type = if is_muc { "groupchat" } else { "chat" };
    let x = super::webxdc::build_realtime_x(data_b64);
    let thread_el = super::webxdc::thread_element(thread);

    let mut msg = Element::builder("message", NS_CLIENT).attr(crate::ncname("to"), to).attr(crate::ncname("type"), msg_type);
    if is_muc_pm {
        msg = msg.append(Element::builder("x", NS_MUC_USER).build());
    }
    if is_omemo(store, cfg, to).await {
        let extra = format!("{}{}", String::from(&x), String::from(&thread_el));
        let env = Envelope::with_content(&extra, cfg.bare(), to, Some(crate::xeps::rfc3339_now()));
        let binding_to = if is_muc_pm { None } else { Some(to) };
        let encrypted = encrypt_envelope(w, store, cfg, to, is_muc, binding_to, env.to_xml().as_bytes()).await?;
        msg = msg
            .append(encrypted)
            .append(omemo::eme_hint())
            .append(Element::builder("no-store", NS_HINTS).build());
    } else {
        msg = msg.append(x).append(thread_el).append(Element::builder("no-store", NS_HINTS).build());
    }
    w.send(msg.build())
}

/// Download + decrypt a received `aesgcm://` file into the downloads folder, then emit
/// [`Event::FileSaved`].
pub async fn download_file(
    events: &Sender<Event>,
    cfg: &AccountConfig,
    url: &str,
    filename: &str,
) -> anyhow::Result<()> {
    let bytes =
        crate::xeps::http_upload::download_any(url, crate::xeps::http_upload::MANUAL_DOWNLOAD_LIMIT).await?;
    let dir = download_dir();
    tokio::fs::create_dir_all(&dir).await.ok();
    // SECURITY: `filename` can come from the sender (the SFS `<name>`). Joining an absolute
    // or `../` name would write anywhere the user can (e.g. ~/.config/autostart/x.desktop),
    // so only a sanitized final component is used, and the result must sit in `dir`
    // (checked again for every candidate in `save_new_file`).
    let name = safe_file_name(filename);
    let save_dir = dir.clone();
    let path = tokio::task::spawn_blocking(move || save_new_file(&save_dir, &name, &bytes))
        .await
        .map_err(|e| anyhow::anyhow!("save task failed: {e}"))?
        .map_err(|e| anyhow::anyhow!("save to {}: {e}", dir.display()))?;
    let _ = events
        .send(Event::FileSaved {
            account_id: cfg.account_id,
            url: url.to_string(),
            path: path.to_string_lossy().into_owned(),
        })
        .await;
    Ok(())
}

fn download_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("XDG_DOWNLOAD_DIR") {
        if !d.is_empty() {
            return std::path::PathBuf::from(d);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    std::path::Path::new(&home).join("Downloads")
}

/// A sender-supplied file name reduced to something safe to create in the downloads folder:
/// only its final path component (no `/`, `\\`, `..`), no control characters, not hidden
/// (a leading `.` is dropped), at most 200 bytes, never empty.
fn safe_file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last.chars().filter(|c| !c.is_control()).collect();
    let mut cleaned = cleaned.trim().trim_start_matches('.').trim().to_string();
    if cleaned.len() > 200 {
        let mut cut = 200;
        while !cleaned.is_char_boundary(cut) {
            cut -= 1;
        }
        // keep the extension if there is a short one
        let ext = cleaned.rsplit_once('.').map(|(_, e)| e.to_string()).filter(|e| e.len() <= 10);
        cleaned.truncate(cut);
        if let Some(ext) = ext {
            if !cleaned.ends_with(&ext) {
                let keep = cut.saturating_sub(ext.len() + 1);
                let mut k = keep;
                while !cleaned.is_char_boundary(k) {
                    k -= 1;
                }
                cleaned.truncate(k);
                cleaned.push('.');
                cleaned.push_str(&ext);
            }
        }
    }
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

/// Save `bytes` as a new file named after `filename` in `dir` and return its path. The data is
/// written to a hidden temporary file first and only then given its name, so the downloads
/// folder never shows a half-written file (crash, full disk). Publishing uses a hard link,
/// which fails instead of replacing: an existing file - also one another download just
/// created under the same name - is never overwritten, and the next free ` (n)` name is taken.
/// On file systems without hard links it falls back to a rename after an existence check.
fn save_new_file(dir: &std::path::Path, filename: &str, bytes: &[u8]) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{filename}.part-{:016x}", rand::random::<u64>()));
    let result = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        for _ in 0..1000 {
            // None: the name and all its numbered variants are taken. (Not decided by checking
            // the returned name afterwards: another save can take a free name in between, and
            // that is no reason to give up - the link below just fails and the next name is tried.)
            let Some(candidate) = unique_path(dir, filename) else {
                break;
            };
            if candidate.parent() != Some(dir) {
                return Err(std::io::Error::other("refusing to save outside the downloads folder"));
            }
            match std::fs::hard_link(&tmp, &candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    if name_taken(&candidate) {
                        continue;
                    }
                    std::fs::rename(&tmp, &candidate)?;
                    return Ok(candidate);
                }
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free file name"))
    })();
    // after a hard link (or on failure) the temporary name goes; after a rename it's gone already
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Whether a directory entry named `p` exists. Unlike `Path::exists` this doesn't follow
/// symlinks, so a broken symlink counts as taken (linking or renaming onto it would fail or
/// replace it).
fn name_taken(p: &std::path::Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// A path in `dir` for `filename` that is free right now (appends ` (n)` before the extension),
/// or `None` when the name and every numbered variant up to ` (999)` are taken.
fn unique_path(dir: &std::path::Path, filename: &str) -> Option<std::path::PathBuf> {
    let candidate = dir.join(filename);
    if !name_taken(&candidate) {
        return Some(candidate);
    }
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{e}")),
        None => (filename.to_string(), String::new()),
    };
    (1..1000).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !name_taken(p))
}

// ============================ incoming =====================================

/// Entry point for an inbound top-level `<message>`. Unwraps carbons/MAM, then routes.
pub async fn handle_incoming(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    calls: &super::jingle::CallRegistry,
    msg: &Element,
) -> anyhow::Result<()> {
    // --- XEP-0353 Jingle Message Initiation (call ringing) — handled before normal messaging.
    if super::jingle::handle_message(w, calls, cfg, events, msg).await {
        return Ok(());
    }

    // --- OMEMO2 device-list PEP notifications.
    if super::omemo::handle_device_list_event(w, store, cfg, events, msg).await {
        return Ok(());
    }

    // --- Social-feed Stories PEP notifications.
    if super::stories::handle_event(store, cfg, events, msg).await {
        return Ok(());
    }

    // --- Feed (XEP-0472 microblog / comments) notifications.
    if super::microblog::handle_event(w, store, cfg, events, msg).await {
        return Ok(());
    }

    // --- carbons (XEP-0280): only trusted if outer-from is our bare JID ---
    if let Some((inner, kind)) = carbons::unwrap(msg, cfg.bare()) {
        let dir = match kind {
            CarbonKind::Sent => Direction::Out,
            CarbonKind::Received => Direction::In,
        };
        return process_payload(w, store, cfg, events, &inner, dir, None, /*live=*/ false, None).await;
    }

    // --- MAM (XEP-0313): <result><forwarded><delay/><message/></forwarded></result> ---
    // Already vetted by `mam::screen_result` on the reader loop (queryid, archive `from`,
    // and in-room inner `from` for MUC archives).
    if let Some(result) = msg.get_child("result", NS_MAM) {
        if let Some(fwd) = result.get_child("forwarded", NS_FORWARD) {
            if let Some(inner) = fwd.get_child("message", NS_CLIENT) {
                let ts = delay_stamp(fwd);
                let dir = direction_of(&inner, cfg.bare());
                // The `<result id>` is the archive id (= the live `<stanza-id>` for the queried
                // archive). Use it as the authoritative stanza-id so a MAM copy dedups against
                // the live one even when the forwarded message omits its `<stanza-id>`.
                let mam_id = result.attr("id").map(str::to_string);
                return process_payload(w, store, cfg, events, &inner, dir, ts, false, mam_id).await;
            }
        }
        return Ok(());
    }

    refresh_room_on_config_change(w, store, cfg, events, msg).await;

    let dir = direction_of(msg, cfg.bare());
    let ts = delay_stamp(msg);
    process_payload(w, store, cfg, events, msg, dir, ts, /*live=*/ true, None).await
}

/// A live notice from a room we are in that its configuration changed (XEP-0045 status 102-104,
/// 170-174, the same set monocles Android reacts to): discover its features again, so the OMEMO
/// room gate (proto-XEP §4.6.12, `process_payload`), the heal exception and the lock follow a
/// room that turns public or private while we sit in it. Only the room sends from its bare JID,
/// and all this does is re-ask that room. Spawned so a slow room doesn't hold up messages.
async fn refresh_room_on_config_change(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    msg: &Element,
) {
    let Some(room) = msg.attr("from").filter(|f| !f.is_empty() && !f.contains('/')) else {
        return;
    };
    let Some(x) = msg.get_child("x", NS_MUC_USER) else { return };
    let changed = x.children().filter(|c| c.name() == "status").any(|c| {
        matches!(c.attr("code").and_then(|v| v.parse::<u32>().ok()), Some(102..=104 | 170..=174))
    });
    if !changed || store.conversation_kind(cfg.account_id, room).await.ok().flatten().as_deref() != Some("muc") {
        return;
    }
    let (w, store, cfg, events, room) =
        (w.clone(), store.clone(), cfg.clone(), events.clone(), room.to_string());
    tokio::task::spawn_local(async move {
        if let Err(e) = super::muc::configure_room(&w, &store, &cfg, &events, &room).await {
            tracing::warn!(%room, error = %e, "muc configure after configuration change");
        }
    });
}

/// Which stored messages an incoming correction/retraction may target: `(direction, occupant
/// id filter)` for [`Store::find_from_sender`], or `None` if it may target none. Our own
/// side may edit our own messages. A MUC participant is identified by their XEP-0421
/// occupant id — without one a MUC edit can't be attributed and is refused (nicks are
/// reusable), exactly like Conversations. In 1:1 / MUC-PM the conversation already pins the
/// counterpart, so the direction suffices.
fn sender_filter<'a>(kind: &str, own_side: bool, occupant_id: Option<&'a str>) -> Option<(&'static str, Option<&'a str>)> {
    if own_side {
        Some(("out", None))
    } else if kind == "muc" {
        occupant_id.map(|occ| ("in", Some(occ)))
    } else {
        Some(("in", None))
    }
}

/// Whether an edit may touch our own message whatever its fingerprint: it is ours and was
/// encrypted by one of our own trusted devices. A message sent on the phone and deleted on
/// another device carries the phone's fingerprint, not the editor's. Own-side content is
/// decrypted under our own bare JID, but that alone is no proof (an undecided key decrypts too),
/// hence [`omemo::is_trusted_own_device_fingerprint`]. A cleartext own-side edit (which our
/// server could forge) keeps the fingerprint check.
async fn edit_from_own_device(store: &Store, cfg: &AccountConfig, own_side: bool, fingerprint: Option<&str>) -> bool {
    match fingerprint {
        Some(fp) if own_side => omemo::is_trusted_own_device_fingerprint(store, cfg, fp).await,
        _ => false,
    }
}

/// [`Store::find_from_sender`] under [`sender_filter`]'s rules. Our own message in a room may
/// also have been sent by another of our devices: its reflection came back from our nick and was
/// stored as incoming under our own occupant id, so an own-side edit in a MUC that matches no
/// outgoing row falls back to that. See [`edit_from_own_device`] for the fingerprint rule.
async fn find_own_or_sender(
    store: &Store,
    cfg: &AccountConfig,
    conv: i64,
    target: &str,
    kind: &str,
    own_side: bool,
    occupant_id: Option<&str>,
    fingerprint: Option<&str>,
) -> anyhow::Result<Option<i64>> {
    let Some((dir, occ)) = sender_filter(kind, own_side, occupant_id) else {
        return Ok(None);
    };
    let fp_filter =
        if edit_from_own_device(store, cfg, own_side, fingerprint).await { None } else { Some(fingerprint) };
    if let Some(mid) = store.find_from_sender(conv, target, dir, occ, fp_filter).await? {
        return Ok(Some(mid));
    }
    if own_side && kind == "muc" {
        if let Some(occ) = occupant_id {
            return Ok(store.find_from_sender(conv, target, "in", Some(occ), fp_filter).await?);
        }
    }
    Ok(None)
}

/// Whether a correction that matched no live message names a retracted one of the same sender
/// side (see [`Store::retracted_from_sender`]); such a correction is dropped, never shown.
async fn correction_targets_retracted(
    store: &Store,
    conv: i64,
    target: &str,
    kind: &str,
    own_side: bool,
    occupant_id: Option<&str>,
) -> anyhow::Result<bool> {
    let Some((dir, occ)) = sender_filter(kind, own_side, occupant_id) else {
        return Ok(false);
    };
    if store.retracted_from_sender(conv, target, dir, occ).await? {
        return Ok(true);
    }
    if own_side && kind == "muc" {
        if let Some(occ) = occupant_id {
            return Ok(store.retracted_from_sender(conv, target, "in", Some(occ)).await?);
        }
    }
    Ok(false)
}

/// Tolerated skew for the SCE `<time>` binding (proto-XEP §4.6.2): ±7 days, generous
/// enough to absorb badly wrong sender clocks.
const SCE_MAX_SKEW_DAYS: i64 = 7;

/// Enforce the XEP-0420 §4.5 / proto-XEP §4.6.1–§4.6.2 SCE envelope binding. Returns `Err(reason)`
/// when the decrypted message MUST be dropped (not surfaced): a `<from>` that isn't the
/// authenticated sender, a `<to>` that isn't the expected recipient (when `expected_to` is
/// `Some`), or a `<time>` failing the XEP-0420 (v0.5.0) verification rule. Defends against the
/// stanza-rerouting attack (§6.9) and long-tail replays (§6.11).
///
/// Per XEP-0420 v0.5.0 the `<time>` stamp is checked against **the sending time derived from
/// the stanza itself** (`stanza_ts`: the delay/MAM stamp, or the receive time for live
/// stanzas) — NOT the local clock alone. This makes MAM catch-up of arbitrary age pass (an old
/// archived message carries an equally old delay stamp), which matters because this check runs
/// after the ratchet has already advanced — a rejected envelope is irrecoverably destroyed —
/// while an old ciphertext replayed as a *fresh* message is rejected (its stamp disagrees with
/// the stanza's sending time). Future-dated stamps beyond the window are always rejected. A
/// missing or unparseable `<time>` is REJECTED: it is a required affix in this SCE profile
/// (§4.6.0) whose sole purpose is replay detection, so tolerating its absence would let an
/// attacker strip it to bypass that defence. A missing `<from>`/`<to>` is parsed as empty and
/// so fails the match — matching Android's hard-abort behaviour.
fn check_sce_binding(
    env: &Envelope,
    sender_bare: &str,
    expected_to: Option<&str>,
    stanza_ts: Option<&str>,
) -> Result<(), String> {
    if !env.from.eq_ignore_ascii_case(sender_bare) {
        return Err(format!("SCE <from> '{}' != authenticated sender '{}'", env.from, sender_bare));
    }
    if let Some(exp) = expected_to {
        if !env.to.eq_ignore_ascii_case(exp) {
            return Err(format!("SCE <to> '{}' != expected recipient '{}'", env.to, exp));
        }
    }
    // <time> is a REQUIRED affix in this profile (§4.6.0): reject a missing or
    // unparseable stamp rather than skipping the replay check (fail-open would
    // let an attacker strip <time> to bypass the defence).
    let stamp = env
        .time
        .as_ref()
        .ok_or_else(|| "SCE envelope missing required <time>".to_string())?;
    let t = chrono::DateTime::parse_from_rfc3339(stamp)
        .map_err(|_| format!("SCE <time> unparseable stamp: '{stamp}'"))?
        .with_timezone(&chrono::Utc);
    let now = chrono::Utc::now();
    let max_skew = SCE_MAX_SKEW_DAYS * 24 * 60 * 60;
    if (t - now).num_seconds() > max_skew {
        return Err(format!("SCE <time> '{stamp}' too far in the future"));
    }
    let reference = stanza_ts
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|r| r.with_timezone(&chrono::Utc))
        .unwrap_or(now);
    if (t - reference).num_seconds().abs() > max_skew {
        return Err(format!(
            "SCE <time> '{stamp}' inconsistent with stanza sending time — possible replay"
        ));
    }
    Ok(())
}

/// XEP-0420 "Server-processed Elements": elements the server must be able to read are
/// forbidden inside the SCE `<content>` and MUST be discarded by receivers when found
/// there — XEP-0334 processing hints, XEP-0359 stanza/origin IDs, XEP-0033 extended
/// addressing, and the XEP-0380 EME marker. This is not mere conformance hygiene: our
/// handlers for these element types deliberately read them from the (unencrypted,
/// server-attested) outer stanza, so accepting a copy from inside the envelope would
/// let a sender smuggle *authenticated-looking* routing/archive/dedup directives —
/// e.g. a forged `<stanza-id>` to poison duplicate suppression — past that design.
fn strip_server_processed(content: Element) -> Element {
    fn forbidden(el: &Element) -> bool {
        el.ns() == "urn:xmpp:hints"
            || (el.ns() == NS_SID && matches!(el.name(), "stanza-id" | "origin-id"))
            || el.ns() == "http://jabber.org/protocol/address"
            || (el.ns() == "urn:xmpp:eme:0" && el.name() == "encryption")
    }
    if !content.children().any(forbidden) {
        return content;
    }
    let mut filtered = Element::bare(content.name().to_string(), content.ns());
    for child in content.children() {
        if forbidden(child) {
            tracing::warn!(
                name = child.name(),
                ns = %child.ns(),
                "discarding server-processed element inside SCE <content> (XEP-0420)"
            );
            continue;
        }
        filtered.append_child(child.clone());
    }
    filtered
}

/// Persist a visible "could not be decrypted" placeholder for an OMEMO2 *content* message
/// (one carrying the outer OMEMO fallback `<body>`) whose payload failed to decrypt or
/// failed the SCE binding/`<time>` check. Mirrors Android's
/// `ENCRYPTION_AXOLOTL_OMEMO2_FAILED` placeholder: dropping silently would let tampering
/// (or a bug) go entirely unnoticed by the user. Metadata-only stanzas (chat states,
/// receipts — no outer body) stay invisible. Best-effort; dedup via origin/stanza id.
#[allow(clippy::too_many_arguments)]
async fn persist_decrypt_failure(
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    msg: &Element,
    conv: i64,
    counterpart_full: &str,
    direction: Direction,
    ts: &str,
    occupant_id: Option<String>,
    stanza_id: Option<String>,
    live: bool,
) {
    persist_failure_placeholder(
        store, cfg, events, msg, conv, counterpart_full, direction, ts, occupant_id, stanza_id,
        live, "⚠ This message could not be decrypted.",
    )
    .await;
}

/// The placeholder row behind [`persist_decrypt_failure`], with the text to show. Also used for
/// OMEMO2 in a room that is not private, which is never decrypted (proto-XEP §4.6.12). The outer
/// fallback `<body>` only decides whether there is anything to show; its text is never used.
#[allow(clippy::too_many_arguments)]
async fn persist_failure_placeholder(
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    msg: &Element,
    conv: i64,
    counterpart_full: &str,
    direction: Direction,
    ts: &str,
    occupant_id: Option<String>,
    stanza_id: Option<String>,
    live: bool,
    text: &str,
) {
    if msg.get_child("body", NS_CLIENT).is_none() {
        return; // metadata-only stanza: nothing renderable was lost
    }
    let origin_id =
        msg.get_child("origin-id", NS_SID).and_then(|e| e.attr("id").map(str::to_string));
    let row = NewMessage {
        conversation_id: conv,
        stanza_id,
        origin_id,
        counterpart: counterpart_full.to_string(),
        direction,
        body: Some(text.to_string()),
        encryption: "omemo2-failed".into(),
        reply_to: None,
        omemo_fingerprint: None,
        attachment: None,
        occupant_id,
        timestamp: ts.to_string(),
        thread: None,
        unstyled: false,
        ephemeral_timer: 0,
    };
    if let Err(e) = persist_and_emit(
        store, cfg, events, conv, row,
        /*bump_unread=*/ direction == Direction::In && live,
        live, false, false,
    )
    .await
    {
        tracing::warn!(error = %e, "failed to persist decrypt-failure placeholder");
    }
}

/// Handle the content of a (possibly-unwrapped) message. For OMEMO2 the body + all
/// metadata are recovered from the decrypted SCE envelope; for plaintext, from the stanza.
async fn process_payload(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    msg: &Element,
    direction: Direction,
    ts_override: Option<String>,
    live: bool,
    mam_id: Option<String>,
) -> anyhow::Result<()> {
    let from = msg.attr("from").unwrap_or_default().to_string();
    let to = msg.attr("to").unwrap_or_default().to_string();
    // counterpart bare JID: the *other* party.
    let counterpart_full = match direction {
        Direction::In => from.clone(),
        Direction::Out => to.clone(),
    };
    let bare = counterpart_full.split('/').next().unwrap_or(&counterpart_full).to_string();
    if bare.is_empty() {
        return Ok(());
    }
    // A MUC private message (XEP-0045 §7.5): a non-groupchat message to/from a room occupant
    // (`room@host/nick`). It gets its OWN conversation keyed by the full occupant JID and kind
    // 'muc_pm', so it shows as a separate "private message" chat rather than inline in the room.
    // Both only for a room we have (Conversations ignores group traffic from rooms it hasn't
    // joined; presence.rs applies the same rule). Otherwise any sender could spawn a fake room,
    // or - with an `<x muc#user>` on a normal message - have their own 1:1 chat treated as a
    // MUC-PM, which skips the SCE `<to>` binding.
    // Several `<x muc#user>`: the room's can't be told from one the sender added (see
    // origin::has_ambiguous_muc_user). Reading it as absent would file a MUC-PM under the bare
    // JID, so the message is dropped.
    if super::origin::has_ambiguous_muc_user(msg) {
        tracing::debug!(from = %counterpart_full, "dropping message with several muc#user elements");
        return Ok(());
    }
    let is_our_room =
        store.conversation_kind(cfg.account_id, &bare).await.ok().flatten().as_deref() == Some("muc");
    let is_groupchat = msg.attr("type") == Some("groupchat");
    if is_groupchat && !is_our_room {
        tracing::debug!(from = %counterpart_full, "dropping groupchat message from a room we don't have");
        return Ok(());
    }
    // An existing private chat with an occupant keeps working after we left its room (leaving
    // deletes only the room's row); only such an existing row qualifies, so a stranger still
    // can't create one.
    let has_resource = counterpart_full.contains('/');
    let is_known_pm = !is_our_room
        && has_resource
        && store.conversation_kind(cfg.account_id, &counterpart_full).await.ok().flatten().as_deref()
            == Some("muc_pm");
    // Our own PM sent from another device (sent carbon / our archive: only our server can hand
    // us those) may start the private chat even here, where we aren't in that room.
    let own_pm = direction == Direction::Out && msg.get_child("x", NS_MUC_USER).is_some();
    let is_muc_pm = !is_groupchat && has_resource && (is_our_room || is_known_pm || own_pm);
    // Marked as a room private message but from no room or private chat we have: don't file it
    // under the bare JID, which for a room we left would mix its occupants into one chat.
    if !is_groupchat && !is_muc_pm && has_resource && msg.get_child("x", NS_MUC_USER).is_some() {
        tracing::debug!(from = %counterpart_full, "dropping room private message from a room we don't have");
        return Ok(());
    }
    let (conv_key, kind): (&str, &str) = if is_muc_pm {
        (counterpart_full.as_str(), "muc_pm")
    } else if is_groupchat {
        (bare.as_str(), "muc")
    } else {
        (bare.as_str(), "chat")
    };
    // Hidden until a message is stored in it (receipts, chat states, ... can come from anyone).
    let conv = store.conversation_id_incoming(cfg.account_id, conv_key, kind).await?;
    // The canonical id for reactions/retractions/dedup is the `<stanza-id>` stamped by the
    // *relevant* archive — the room for a MUC, our account otherwise — and only if that archive
    // advertises XEP-0359 (else the sender could have forged it; see stanza_id.rs). Failing
    // that, the MAM `<result id>` (already vetted by mam::screen_result). Never an arbitrary
    // `<stanza-id>`: its `by` is sender-controlled. Note: a MUC message can also arrive via the
    // account archive, where the MAM result id is the account id, *not* the room id —
    // preferring the by=room `<stanza-id>` keeps everyone's reactions on the same key.
    let want_by = if kind == "muc" { bare.as_str() } else { cfg.bare() };
    // Delivered as a (screened) MAM result rather than live or as a carbon.
    let from_archive = mam_id.is_some();
    let stanza_id = super::stanza_id::trusted(msg, cfg.account_id, want_by).or(mam_id);
    // Effective message timestamp (delay-corrected) for the stored row.
    let ts = ts_override.unwrap_or_else(|| crate::xeps::rfc3339_now());

    // The actual sender is the inner message's `from` (correct for sent-carbons too).
    let sender_bare = from.split('/').next().unwrap_or(&from).to_string();

    // XEP-0421 occupant id (MUC). If this stanza is from our own nick, it tells us our own
    // occupant id — remember it so we can attribute/toggle our own reactions consistently.
    // Only an unambiguous one (exactly one element) counts - see origin::only_child_id.
    let occupant_id = super::origin::only_child_id(msg, "occupant-id", NS_OCCUPANT);
    // For an OMEMO MUC message the crypto sender is the occupant's *real* bare JID (we encrypt
    // to/decrypt under real JIDs, never the room JID). Resolve it from the message's
    // `<x muc#user><item jid>` (preferred — also refreshes our occupant cache) or, failing
    // that, the occupant table populated from presence. Falls back to `sender_bare`.
    let mut omemo_sender_bare = sender_bare.clone();
    let mut is_own_muc_echo = false;
    // Whether an own echo is *proven* ours rather than only under our nick: by our occupant id,
    // by the archive naming our real JID, or live (the room keeps nicks unique among the
    // occupants present). In an archive the nick may have been someone else's while we were away,
    // so a nick alone may skip the self-decrypt but never makes a message ours (shown as ours,
    // able to edit or retract ours).
    let mut self_confirmed = false;
    if kind == "muc" {
        let nick = from.split('/').nth(1).unwrap_or("").to_string();
        // A real JID carried on the stanza itself. Only the room's own archive attaches this
        // authoritatively (the copy reached us via mam::screen_result, from the room); on a live
        // message the `<x muc#user>` may have been written by the sending occupant — many
        // services pass client payloads through — so it could claim anyone's real JID. Live
        // messages resolve through the presence-derived occupant table instead (Conversations:
        // the true counterpart is only read from a message for MAM results). It never updates
        // that table: an archived nick→JID mapping may be stale.
        let item_jid = if from_archive {
            msg.get_child("x", NS_MUC_USER)
                .and_then(|x| x.get_child("item", NS_MUC_USER))
                .and_then(|item| item.attr("jid").map(str::to_string))
        } else {
            None
        };
        if !nick.is_empty() {
            let resolved = item_jid
                .as_deref()
                .map(|j| j.split('/').next().unwrap_or(j).to_string())
                .or(store.muc_occupant_real_jid(conv, &nick).await.ok().flatten());
            if let Some(real) = resolved {
                omemo_sender_bare = real;
            }
            // Our own reflected groupchat message (from this or another of our devices). Like
            // monocles Android's isSelfInConference: the room-assigned occupant id decides when
            // we know ours (it is per real user, and the nick may have been someone else's while
            // we were away); otherwise our nick does - unless the archive names another real JID.
            let self_occupant = store.muc_self_occupant(conv).await.unwrap_or(None);
            let is_self = match (&occupant_id, &self_occupant) {
                (Some(occ), Some(own)) => occ == own,
                _ => store.muc_nick(conv).await.unwrap_or(None).as_deref() == Some(nick.as_str()),
            };
            let archive_names_other = item_jid
                .as_deref()
                .is_some_and(|j| !super::origin::bare(j).eq_ignore_ascii_case(cfg.bare()));
            if is_self && !archive_names_other {
                is_own_muc_echo = true;
                let occupant_proves = matches!((&occupant_id, &self_occupant), (Some(occ), Some(own)) if occ == own);
                let archive_proves = item_jid
                    .as_deref()
                    .is_some_and(|j| super::origin::bare(j).eq_ignore_ascii_case(cfg.bare()));
                self_confirmed = occupant_proves || archive_proves || live;
                // Our real JID, whatever the occupant table says: an OMEMO2 echo from one of
                // our other devices is decrypted - and its SCE <from> bound - under it.
                omemo_sender_bare = cfg.bare().to_string();
                // Learn our occupant id from our own message only while presence hasn't told us
                // (presence stays the authority), and only from one proven ours: an impostor
                // under our nick must not set it.
                if let (true, Some(occ), None) = (self_confirmed, &occupant_id, &self_occupant) {
                    let _ = store.set_muc_self_occupant(conv, occ).await;
                }
            }
        }
        // XEP-0045 §8.1 room subject/topic. The room sends its current subject (live) right
        // after we join; only trust live stanzas so backward history paging can't clobber it
        // with a stale topic.
        if live {
            if let Some(subject) = msg.get_child("subject", NS_CLIENT) {
                let _ = store.set_muc_subject(conv, &subject.text()).await;
            }
        }
    }

    // Our own message reflected by the room - one we sent from another device lands here first -
    // is stored as outgoing, like a 1:1 sent carbon: shown as ours (Edit / Delete…), never
    // counted unread or notified.
    let direction = if self_confirmed { Direction::Out } else { direction };

    // Our own encrypted message reflected by the room. Sent by this device: we never encrypt to
    // our sending device, so skip the (impossible) self-decrypt and just backfill the
    // room-assigned stanza-id onto the locally-stored copy, so reactions to our own messages
    // resolve. Sent by another of our devices (which wraps the key for us, like monocles
    // Android's findOwnSessions): decrypt it like any room message below, or it would never
    // show here. (Plaintext echoes still flow through the normal dedup below.)
    let own_encrypted_echo = match msg.get_child("encrypted", omemo::NS_OMEMO2) {
        Some(enc) if is_own_muc_echo => !omemo::is_from_our_other_device(store, cfg, enc).await,
        _ => false,
    };
    if own_encrypted_echo {
        if let Some(origin) = msg.get_child("origin-id", NS_SID).and_then(|e| e.attr("id")) {
            if let Some(sid) = &stanza_id {
                let _ = store.backfill_stanza_id(conv, origin, sid, occupant_id.as_deref()).await;
            }
            // A retraction of ours that came first (archive paging) and found our copy without
            // the room stanza-id it addresses: apply it now. Only a proven own echo, and under
            // the copy's own fingerprint, as for a live retraction.
            if self_confirmed {
                if let Some(row) = store.message_by_marker(conv, origin).await?
                    .filter(|r| r.direction == "out" && !r.retracted)
                {
                    let ids: Vec<&str> = [Some(origin), stanza_id.as_deref()].into_iter().flatten().collect();
                    if store
                        .take_pending_retraction(conv, &ids, "out", occupant_id.as_deref(), row.omemo_fingerprint.as_deref())
                        .await?
                    {
                        let old = store.retract_message_id(row.id).await?;
                        let _ = events.send(Event::MessageRetracted {
                            account_id: cfg.account_id, conversation_id: conv, message_id: row.id, body: old.body, attachment: old.attachment,
                        }).await;
                    }
                }
            }
        }
        return Ok(());
    }

    // Expected SCE `<to>` recipient (§4.6.1): the room bare JID for a groupchat; the counterpart
    // for our own carbon-sent copy; our own bare JID for an incoming 1:1. A muc_pm uses an
    // occupant-scoped `<to>` with no canonical bare form, so it's left unbound (`None`). This is
    // ALSO the payload context-binding recipient (§5.4.2), so it must be computed *before*
    // decryption (the GCM AAD depends on it) and reused for the SCE `<to>` check below.
    let expected_to: Option<&str> = if kind == "muc" {
        Some(bare.as_str())
    } else if kind == "muc_pm" {
        None
    } else if matches!(direction, Direction::Out) {
        Some(bare.as_str())
    } else {
        Some(cfg.bare())
    };

    // Recover the per-conversation content: for OMEMO2 the decrypted SCE envelope content
    // (body + ALL metadata); for plaintext, the stanza itself.
    // OMEMO is only offered in members-only, non-anonymous rooms, so nobody legitimate encrypts
    // anywhere else. Anyone can join an open room: do not let them make us set up sessions,
    // consume prekeys or answer. Unknown room features count as public. Covers private messages
    // through the room too (`bare` is the room JID for both kinds). Mirrors Android's
    // MessageParser; proto-XEP §4.6.12. Our own echoes were handled above. Nothing is
    // decrypted; a content message leaves a placeholder, so a member who kept encryption on
    // after the room turned public does not silently vanish (metadata-only stanzas stay unseen).
    if (kind == "muc" || kind == "muc_pm")
        && msg.get_child("encrypted", omemo::NS_OMEMO2).is_some()
        && !store.muc_omemo_capable(cfg.account_id, &bare).await.unwrap_or(false)
    {
        tracing::debug!(room = %bare, kind, "omemo: not decrypting OMEMO2 message in non-private room");
        persist_failure_placeholder(
            store, cfg, events, msg, conv, &counterpart_full, direction, &ts,
            occupant_id.clone(), stanza_id.clone(), live,
            "⚠ Encrypted message not decrypted: this group chat is not private.",
        )
        .await;
        return Ok(());
    }

    let (content, encryption, fingerprint) =
        if let Some(enc_el) = msg.get_child("encrypted", omemo::NS_OMEMO2) {
            match omemo::decrypt_message(store, cfg, events, enc_el, &omemo_sender_bare, expected_to).await {
                Ok(dec) => {
                    // A key-exchange message consumed one of our one-time pre-keys; top up
                    // + republish the bundle so we don't run out / advertise consumed keys.
                    // In its own task: the publish can take minutes on a server that throttles
                    // client input, and this message must not wait for it to be shown.
                    if dec.was_kex {
                        let (w, store, cfg) = (w.clone(), store.clone(), cfg.clone());
                        tokio::task::spawn_local(async move {
                            if let Err(e) = omemo::maintain_and_republish(&w, &store, &cfg).await {
                                tracing::warn!(error = %e, "omemo prekey replenish");
                            }
                        });
                    }
                    // XEP-0384 heartbeat: a long one-directional chain reached the ratchet-counter
                    // threshold, so reply with an empty OMEMO message to force a DH-ratchet step
                    // (restores break-in recovery, bounds skipped-key storage). Best-effort.
                    if dec.heartbeat_due {
                        if let Err(e) =
                            omemo::send_heartbeat(w, store, cfg, &omemo_sender_bare, dec.sender_device)
                                .await
                        {
                            tracing::warn!(error = %e, "omemo heartbeat failed");
                        }
                    }
                    // Peer-initiated sessions never delivered the sender's pq_ik (it only
                    // travels in the published bundle) — pin it now if it is missing, so the
                    // hybrid fingerprint can be displayed. Best-effort, once per device per run.
                    if let Err(e) = omemo::reconcile_pq_pin_if_missing(
                        w,
                        store,
                        cfg,
                        &omemo_sender_bare,
                        dec.sender_device,
                    )
                    .await
                    {
                        tracing::warn!(error = %e, "omemo pq pin reconciliation failed");
                    }
                    // A key-transport message (no <payload>) re-synced the session as a side
                    // effect of decrypting the key; there is no content to display.
                    if dec.key_transport {
                        return Ok(());
                    }
                    match Envelope::from_xml(&String::from_utf8_lossy(&dec.envelope)) {
                        Ok(env) => {
                            // Enforce the SCE envelope binding (§4.6.1/§4.6.2): the `<from>` must be
                            // the authenticated sender, the `<to>` the expected recipient (computed
                            // above), and the `<time>` within the skew window — else drop the
                            // message (a stanza-rerouting / replay defence). The reference for the
                            // `<time>` window is NOT the stored (display) timestamp: see
                            // sce_time_reference — a sender's own `<delay/>` must not be able to
                            // move the window onto the ciphertext it is replaying.
                            let sce_reference = sce_time_reference(msg, live, &ts);
                            if let Err(reason) =
                                check_sce_binding(&env, &omemo_sender_bare, expected_to, Some(sce_reference.as_str()))
                            {
                                tracing::warn!(%reason, "omemo SCE binding rejected");
                                persist_decrypt_failure(
                                    store, cfg, events, msg, conv, &counterpart_full,
                                    direction, &ts, occupant_id.clone(), stanza_id.clone(), live,
                                )
                                .await;
                                return Ok(());
                            }
                            // Re-parse the SCE <content> children into a queryable element.
                            let wrapped = format!("<content xmlns='{NS_CLIENT}'>{}</content>", env.content_inner);
                            match wrapped.parse::<Element>() {
                                Ok(el) => (strip_server_processed(el), "omemo2", Some(dec.fingerprint)),
                                Err(e) => {
                                    tracing::warn!(error = %e, "omemo SCE content parse failed");
                                    persist_decrypt_failure(
                                        store, cfg, events, msg, conv, &counterpart_full,
                                        direction, &ts, occupant_id.clone(), stanza_id.clone(), live,
                                    )
                                    .await;
                                    return Ok(());
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "omemo SCE parse failed");
                            persist_decrypt_failure(
                                store, cfg, events, msg, conv, &counterpart_full,
                                direction, &ts, occupant_id.clone(), stanza_id.clone(), live,
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "omemo decrypt failed");
                    // Surface a visible failure placeholder for content messages (silent
                    // loss would hide tampering or session breakage from the user)…
                    persist_decrypt_failure(
                        store, cfg, events, msg, conv, &counterpart_full,
                        direction, &ts, occupant_id.clone(), stanza_id.clone(), live,
                    )
                    .await;
                    // …then recover: couldn't decrypt a message from this peer (e.g. a stale
                    // session after a reset on either side). Forget any cached
                    // establish-failure for them, then proactively re-handshake with a
                    // key-transport heal so their *next* message decrypts even if we never
                    // send one ourselves (Android-style recovery).
                    omemo::forget_jid_failures(cfg.account_id, &omemo_sender_bare);
                    if let Some(sid) = enc_el
                        .get_child("header", omemo::NS_OMEMO2)
                        .and_then(|h| h.attr("sid"))
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        // Only private rooms (members-only + non-anonymous) get this far: OMEMO
                        // in any other room was dropped before decryption.
                        let private_room = kind == "muc";
                        if let Err(he) =
                            omemo::heal_session(
                                w, store, cfg, &omemo_sender_bare, sid, private_room,
                            )
                            .await
                        {
                            tracing::warn!(error = %he, "omemo heal failed");
                        }
                    }
                    return Ok(());
                }
            }
        } else {
            (msg.clone(), "none", None)
        };

    // Strict mode: in a chat set to PQ OMEMO2 everything about the conversation travels inside
    // the encryption. An unencrypted stanza there can still be shown as an (unencrypted)
    // message, but its receipts, read markers, typing, reactions, timer changes and app updates
    // are the server's word, not the contact's - drop them before any handler sees them.
    let content = if encryption != "omemo2"
        && store.conversation_encryption_by_id(conv).await.ok().flatten().as_deref() == Some("omemo2")
    {
        strip_unauthenticated_metadata(content)
    } else {
        content
    };

    // Whether this stanza was sent by us (another of our devices, or our own MUC reflection,
    // which arrives as Direction::In from our nick).
    // A proven own room echo already turned into Direction::Out above.
    let own_side = direction == Direction::Out;

    // Disappearing messages. The timer a message carries is that message's own; whether the
    // chat's setting follows is decided by timer_setting_change. 1:1 chats only.
    let message_timer = ephemeral_stamp(&content);
    if kind == "chat" {
        // Every message of a chat with a timer is stamped with it (monocles Android stamps body-
        // less WebXDC updates and the like too), so "no body" does not make a timer change.
        let with_content = !is_timer_change_only(&content);
        let wants_out = content.get_child("i-want-out", NS_EPHEMERAL).is_some();
        if let Some(seconds) = timer_setting_change(encryption == "omemo2", with_content, message_timer, wants_out) {
            // `ts` is the sender's or the server's clock; the store never lets it lie ahead of ours.
            let now = chrono::Utc::now().timestamp();
            if store.set_conversation_ephemeral_timer(conv, seconds, unix_seconds(&ts), now).await.unwrap_or(false) {
                let _ = events.send(Event::EphemeralTimerChanged {
                    account_id: cfg.account_id, conversation_id: conv, seconds,
                }).await;
            }
        }
    }

    // --- markers (0333) / receipts (0184) / chat-states (0085) from the content ---
    // Only the counterpart (an incoming stanza in this conversation) can confirm delivery/read
    // of one of *our* messages in this conversation. Our own devices' markers (carbons/echoes)
    // say nothing about the peer, and an id from another conversation is never touched.
    let from_peer = direction == Direction::In && !is_own_muc_echo;
    for (el, ns, state) in [("received", NS_RECEIPTS, "received"), ("displayed", NS_MARKERS, "displayed")] {
        if let Some(id) = content.get_child(el, ns).and_then(|e| e.attr("id")) {
            if from_peer && store.mark_outgoing_state(conv, id, state).await? {
                let _ = events.send(Event::MessageState { marker_id: id.into(), state: state.into() }).await;
            }
        }
    }
    if live {
        for st in ["composing", "paused", "active", "gone", "inactive"] {
            if content.get_child(st, NS_CHATSTATES).is_some() {
                let _ = events.send(Event::ChatState { full_jid: from.clone(), state: st.into() }).await;
            }
        }
    }

    // XEP-0444 reactions (full replace for the reactor).
    if let Some(reactions) = content.get_child("reactions", NS_REACTIONS) {
        if let Some(target) = reactions.attr("id") {
            let emojis: Vec<String> = reactions
                .children()
                .filter(|c| c.name() == "reaction")
                .map(|r| r.text())
                .collect();
            // Attribute the reaction to a reactor key. In a MUC (XEP-0444 + XEP-0421) that is
            // the sender's stable occupant id; our own reactions are keyed by *our* occupant
            // id too (see react()), so a reflected own-reaction lands on the same key and
            // doesn't double-count. In 1:1 it's our bare JID (out) or the counterpart's (in).
            let reactor = if kind == "muc" {
                match &occupant_id {
                    Some(occ) => occ.clone(),
                    // No occupant id: the room doesn't support XEP-0421 — fall back to the
                    // full occupant JID so different participants stay distinct.
                    None => from.clone(),
                }
            } else if direction == Direction::Out {
                cfg.bare().to_string()
            } else {
                bare.clone()
            };
            // Display name for the reaction tooltip: "You" for our own, the MUC nick for
            // group-chat participants, else the 1:1 counterpart's bare JID.
            let is_self = direction == Direction::Out
                || (kind == "muc"
                    && occupant_id.is_some()
                    && store.muc_self_occupant(conv).await.unwrap_or(None) == occupant_id);
            let reactor_nick = if is_self {
                "You".to_string()
            } else if kind == "muc" {
                from.split('/').nth(1).unwrap_or(&from).to_string()
            } else {
                bare.clone()
            };
            // Like Conversations, a reaction for a message we don't have is dropped.
            if let Some(target_msg) = store.message_by_marker(conv, target).await? {
                store.set_reactions(target_msg.id, &reactor, Some(&reactor_nick), &emojis).await?;
                let tallies = store.reactions(target_msg.id).await?;
                let _ = events.send(Event::ReactionsUpdated {
                    account_id: cfg.account_id, conversation_id: conv, message_id: target_msg.id, tallies,
                }).await;
            }
        }
        return Ok(());
    }

    // XEP-0425 moderation. Only the room itself (its bare JID — never an occupant) may
    // moderate, only by the room-assigned stanza-id, and only in the clear: it's the MUC
    // service acting, which can't encrypt. Any message from the room carrying the payload is
    // consumed here, so its fallback body is never stored.
    if kind == "muc" && !from.contains('/') {
        if let Some((target, reason)) = super::moderation::moderation_target(msg) {
            match store.find_by_stanza_id(conv, &target).await? {
                Some(mid) => {
                    let old = store.moderate_message_id(mid, reason.as_deref()).await?;
                    let _ = events.send(Event::MessageRetracted {
                        account_id: cfg.account_id, conversation_id: conv, message_id: mid, body: old.body, attachment: old.attachment,
                    }).await;
                }
                // Not here (yet): paging back through an archive that keeps originals can bring
                // the moderated message after its moderation — drop it when it shows up.
                None => store.add_pending_moderation(conv, &target).await?,
            }
            return Ok(());
        }
    }
    // XEP-0425 §6 tombstone: the room archive replaced a moderated message with a body-less
    // `<retracted><moderated/></retracted>` stub. Only trusted from a (screened) archive result,
    // and it can only tombstone the row with its *own* stanza-id — so a forged one can at most
    // hide itself. Never inserted as a new message.
    if kind == "muc" && from_archive {
        if let Some(reason) = super::moderation::tombstone(msg) {
            if let Some(sid) = stanza_id.as_deref() {
                if let Some(mid) = store.find_by_stanza_id(conv, sid).await? {
                    let old = store.moderate_message_id(mid, reason.as_deref()).await?;
                    let _ = events.send(Event::MessageRetracted {
                        account_id: cfg.account_id, conversation_id: conv, message_id: mid, body: old.body, attachment: old.attachment,
                    }).await;
                }
            }
            return Ok(());
        }
    }
    // A room message moderated before it reached us (see above): never stored.
    if kind == "muc" {
        if let Some(sid) = stanza_id.as_deref() {
            if store.take_pending_moderation(conv, sid).await? {
                tracing::debug!(%sid, "dropping a message that was moderated before it arrived");
                return Ok(());
            }
        }
    }

    // XEP-0424 retraction. Only the original sender may retract (find_from_sender).
    if let Some(retract) = content.get_child("retract", NS_RETRACT) {
        // A retraction claiming to be a XEP-0425 moderation that didn't come from the room
        // itself (those were consumed above) is forged and MUST be discarded - not treated as
        // the sender's own retraction.
        if retract.get_child("moderated", super::moderation::NS_MODERATE).is_some() {
            tracing::debug!(%from, "discarding a moderation not sent by the room");
            return Ok(());
        }
        if let Some(target) = retract.attr("id") {
            // Like corrections: an encrypted message can only be retracted under the same
            // OMEMO fingerprint, else the peer's server could forge a plaintext retraction and
            // delete it. (OMEMO2 retractions travel inside the SCE envelope on both clients, so
            // this costs no legitimate retraction.)
            let mid = find_own_or_sender(
                store, cfg, conv, target, kind, own_side, occupant_id.as_deref(), fingerprint.as_deref(),
            ).await?;
            match (mid, sender_filter(kind, own_side, occupant_id.as_deref())) {
                (Some(mid), _) => {
                    let old = store.retract_message_id(mid).await?;
                    let _ = events.send(Event::MessageRetracted {
                        account_id: cfg.account_id, conversation_id: conv, message_id: mid, body: old.body, attachment: old.attachment,
                    }).await;
                }
                // Not here (yet): paging back through an archive brings a retraction before the
                // message it removes - tombstone that message when it shows up.
                (None, Some((dir, occ))) => {
                    tracing::debug!(%from, %target, "retraction for a message we don't have yet");
                    let any_own = edit_from_own_device(store, cfg, own_side, fingerprint.as_deref()).await;
                    store.add_pending_retraction(conv, target, dir, occ, fingerprint.as_deref(), any_own).await?;
                }
                (None, None) => tracing::debug!(%from, %target, "ignoring retraction: sender can't be attributed"),
            }
        }
        return Ok(());
    }

    // Live location update/stop (monocles Android): an invisible message. Believed only inside
    // PQ OMEMO2, as on Android (anyone can put it into a plaintext stanza), and it can only
    // move or end a share of the same sender in this conversation (Store::update_live_location).
    if super::live_location::is_control(&content) {
        if encryption != "omemo2" {
            tracing::debug!(%from, "ignoring a live-location update outside OMEMO2");
            return Ok(());
        }
        let moved = match super::live_location::parse_control(&content) {
            Some(super::live_location::LiveControl::Update { session_id, lat, lon }) => {
                let now = chrono::Utc::now().timestamp();
                store.update_live_location(conv, &session_id, &omemo_sender_bare, lat, lon, now).await?
            }
            Some(super::live_location::LiveControl::Stop { session_id }) => {
                store.stop_live_location(conv, &session_id, &omemo_sender_bare).await?
            }
            None => None,
        };
        if let Some(mid) = moved {
            // shown again with the new position / as ended
            if let Some(row) = fetch_row(store, conv, mid).await {
                let _ = events
                    .send(Event::MessageEdited { account_id: cfg.account_id, conversation_id: conv, message: row })
                    .await;
            }
        }
        return Ok(());
    }

    // WebXDC (urn:xmpp:webxdc:0) status update / realtime data — an *invisible* message tied to a
    // `.xdc` app instance by its `<thread>`. Stored (or forwarded for realtime) and pushed to an
    // open app view; never shown as a chat bubble.
    if let Some(x) = content.get_child("x", super::webxdc::NS_WEBXDC) {
        if let Some(thread) = content.get_child("thread", NS_CLIENT).map(|t| t.text()).filter(|s| !s.is_empty()) {
            // The crypto sender (real bare JID in a MUC) authored the update.
            let info = content.get_child("body", NS_CLIENT).map(|b| b.text()).filter(|s| !s.is_empty());
            let wxdc_origin = msg.get_child("origin-id", NS_SID).and_then(|e| e.attr("id"));
            super::webxdc::handle_incoming_update(
                store, cfg, events, &thread, &omemo_sender_bare, wxdc_origin, x, info.as_deref(),
            ).await?;
            // An update's `info` is a human-readable line shown in the chat (like monocles Android):
            // with `info`, fall through so it renders as a normal message; without, it's invisible
            // (pure app-state sync / realtime).
            if info.is_none() {
                return Ok(());
            }
        }
    }

    // Stickers (XEP-0231 BoB). Two wire forms, both handled:
    //  • inline: a `<data xmlns='urn:xmpp:bob'>` element carries the bytes;
    //  • by reference: an XHTML `<img src='cid:…' alt=':shortcode:'/>`, bytes fetched via a BoB IQ.
    // We persist any inline bytes, fetch any referenced-but-missing ones, then rewrite the body so
    // each sticker sits where its `:shortcode:` fallback was (a `cid:` token the UI renders as a
    // small inline image). A sticker-only message becomes a bare `cid:` body (a big standalone
    // sticker).
    //
    // PRIVACY: a BoB fetch is a *cleartext* IQ, so we NEVER fetch for an encrypted message — that
    // would leak the sticker image of an E2EE chat onto the wire. An encrypted sticker MUST be
    // carried inline (`<data>` inside the SCE envelope); if it isn't, we fall back to its text.
    for data in content.children().filter(|c| c.name() == "data" && c.ns() == super::bob::NS_BOB) {
        if let Some((cid, bytes)) = super::bob::parse_data(data) {
            let _ = super::bob::save(&cid, &bytes);
        }
    }
    // All sticker references: `<img>` refs (with their `:shortcode:` alt) ∪ inline `<data>` cids.
    let mut refs = super::bob::img_refs(&content);
    for data in content.children().filter(|c| c.name() == "data" && c.ns() == super::bob::NS_BOB) {
        if let Some(cid) = data.attr("cid") {
            if !refs.iter().any(|(s, _)| s == cid) {
                refs.push((cid.to_string(), None));
            }
        }
    }
    // Each fetch is a cleartext IQ awaited right here: a message naming many cids must not
    // stall processing (or make us send a burst of requests), so only a few are fetched.
    const MAX_BOB_FETCHES_PER_MESSAGE: usize = 4;
    let mut fetches = 0usize;
    for (ssp, _) in &refs {
        let uri = format!("cid:{ssp}");
        if !super::bob::is_cached(&uri) && encryption != "omemo2" {
            if fetches >= MAX_BOB_FETCHES_PER_MESSAGE {
                continue;
            }
            fetches += 1;
            // Cleartext fetch — only for an unencrypted chat. Best-effort; on failure we fall
            // back to the text/shortcode body rather than a broken image.
            match super::bob::fetch(w, &from, ssp).await {
                Ok(bytes) => {
                    let _ = super::bob::save(&uri, &bytes);
                }
                Err(e) => tracing::warn!(error = %e, cid = %ssp, "BoB sticker fetch"),
            }
        }
    }
    let cached: Vec<(String, Option<String>)> = refs
        .into_iter()
        .filter(|(ssp, _)| super::bob::is_cached(&format!("cid:{ssp}")))
        .collect();

    let raw_body_opt = content.get_child("body", NS_CLIENT).map(|b| b.text());
    let synthesized = if cached.is_empty() {
        None
    } else {
        let raw = raw_body_opt.clone().unwrap_or_default();
        let trimmed = raw.trim();
        // A sticker-only message (no text, or just the `:shortcode:`/`cid:`) → a bare `cid:` body
        // (rendered as one big standalone sticker).
        if cached.len() == 1
            && (trimmed.is_empty() || trimmed.starts_with("cid:") || is_shortcode_only(trimmed))
        {
            Some(format!("cid:{}", cached[0].0))
        } else {
            // Text + sticker(s): put each `cid:` token where its `:shortcode:` was, else append.
            let mut b = raw;
            for (ssp, alt) in &cached {
                let uri = format!("cid:{ssp}");
                let placed = alt
                    .as_deref()
                    .and_then(|a| b.find(a).map(|p| (p, a.len())))
                    .map(|(p, len)| b.replace_range(p..p + len, &uri))
                    .is_some();
                if !placed && !b.contains(&uri) {
                    if !b.is_empty() {
                        b.push(' ');
                    }
                    b.push_str(&uri);
                }
            }
            Some(b)
        }
    };
    let Some(raw_body) = synthesized.or(raw_body_opt) else {
        return Ok(());
    };
    // Drop the XEP-0461 `> quoted…` fallback prefix — we render the quote from the reply target.
    let body = strip_reply_fallback(&content, &raw_body);
    // File share with a caption: an <x xmlns='jabber:x:oob'><url> (inside the decrypted SCE for
    // OMEMO2, on the outer stanza for plaintext) carries the file URL, while the body holds the
    // caption with the URL span marked by a <fallback for='oob'>. Pull the URL into the
    // attachment column and strip its span so `body` is just the caption. Files without a
    // caption keep body = URL and no attachment (unchanged legacy behavior).
    // A message may share SEVERAL files (XEP-0447): one <file-sharing/> per file, each with its
    // own URL and metadata, while the body lists every URL and <x oob> names only the first.
    // When they are present they are authoritative — they describe the same files the body URLs
    // do, with names and sizes the URL alone cannot give us.
    let sfs = sfs_files(&content);
    let (body, attachment) = match attachment_json_files(&sfs) {
        Some(json) => {
            let stripped = strip_fallback_spans(&content, &body, &[NS_OOB, NS_SFS]);
            // Senders that describe their files but mark no fallback span leave the URLs in the
            // body; the files are rendered from `attachment`, so drop them and keep the caption.
            (strip_file_urls(&stripped, &sfs), Some(json))
        }
        None => match oob_file_url(&content) {
            Some(url) => (strip_fallback_for(&content, &body, NS_OOB), Some(attachment_json(&url))),
            None => (body, None),
        },
    };

    // XEP-0308 correction of an existing message.
    // Only the original sender may correct (find_from_sender); a correction that matches no
    // message of theirs falls through and is shown as a new message, like Conversations.
    if let Some(replace) = content.get_child("replace", NS_CORRECT) {
        if let Some(target) = replace.attr("id") {
            let mid = find_own_or_sender(
                store, cfg, conv, target, kind, own_side, occupant_id.as_deref(), fingerprint.as_deref(),
            ).await?;
            if let Some(mid) = mid {
                store.correct_message(mid, target, &body, encryption, fingerprint.as_deref()).await?;
                // In the room archive the correction is its own message: remember its stanza-id
                // (room-stamped only), so moderating this message removes it as well.
                // For a room, `stanza_id` is the room-stamped id or the room archive's result
                // id (mam::screen_result drops groupchat from the account archive).
                if kind == "muc" {
                    if let Some(sid) = stanza_id.as_deref() {
                        let _ = store.add_message_version(mid, sid).await;
                    }
                }
                if let Some(row) = fetch_row(store, conv, mid).await {
                    let _ = events.send(Event::MessageEdited {
                        account_id: cfg.account_id, conversation_id: conv, message: row,
                    }).await;
                }
                return Ok(());
            }
            if correction_targets_retracted(store, conv, target, kind, own_side, occupant_id.as_deref()).await? {
                tracing::debug!("ignoring correction of a retracted message");
                return Ok(());
            }
        }
    }

    let origin_id = msg.get_child("origin-id", NS_SID).and_then(|e| e.attr("id").map(str::to_string));
    // The sender's stanza `id`, when it isn't the origin-id: monocles Android and Conversations
    // address corrections/retractions to it (XEP-0308: the original message's id), and send no
    // origin-id on a MUC private message or in a room that keeps message ids (muc#stable_id).
    // Kept apart from origin_id, which is a dedup key - stanza ids need not be unique. Only ever
    // an edit target, always matched under `sender_filter` (in a room: the same occupant id), so
    // a reused id never reaches someone else's message.
    let remote_id = msg.attr("id")
        .filter(|id| !id.is_empty() && Some(*id) != origin_id.as_deref())
        .map(str::to_string);
    let reply_to = content.get_child("reply", NS_REPLY).and_then(|e| e.attr("id").map(str::to_string));

    // For MUC notification filtering: is this incoming message a highlight (mentions our
    // nick/name, is a private MUC message directed at us, or buzzes us with XEP-0224
    // attention), and/or does it reply to one of our own messages?
    let mut mentioned = false;
    let mut reply_to_me = false;
    if direction == Direction::In && kind == "muc" {
        // XEP-0224 attention ("buzz") counts as a highlight.
        // Read from the stanza itself only when that is all there is: beside an OMEMO2
        // message it would be something the server could have added.
        let is_attention = content.get_child("attention", NS_ATTENTION).is_some()
            || (encryption != "omemo2" && msg.get_child("attention", NS_ATTENTION).is_some());
        // Highlight on our MUC nick *and* our display name (the account's local part), like
        // monocles Android matches both getActualNick() and getActualName().
        let mut names: Vec<String> = Vec::new();
        if let Ok(Some(nick)) = store.muc_nick(conv).await {
            if !nick.is_empty() {
                names.push(nick);
            }
        }
        let display = cfg.bare().split('@').next().unwrap_or("").to_string();
        if !display.is_empty() && !names.iter().any(|n| n == &display) {
            names.push(display);
        }
        mentioned = is_attention || names.iter().any(|n| mentions_nick(&body, n));

        // In a room a reply names the room's stanza-id; an origin-id is the sender's choice.
        if let Some(target) = &reply_to {
            if let Ok(Some(direction)) = store.direction_by_stanza_id(conv, target).await {
                reply_to_me = direction == "out";
            }
        }
    }

    // Auto-send a delivery receipt for live 1:1 / MUC-PM messages that requested one (encrypted
    // when the conversation is OMEMO2). For a PM the receipt goes to the occupant JID.
    if live
        && direction == Direction::In
        && (kind == "chat" || kind == "muc_pm")
        && msg.get_child("request", NS_RECEIPTS).is_some()
    {
        // Reference the message's own id (origin-id = the sender's @id) so the sender can
        // match the receipt; fall back to the server stanza-id.
        if let Some(rid) = origin_id.clone().or_else(|| stanza_id.clone()) {
            let received = Element::builder("received", NS_RECEIPTS).attr(crate::ncname("id"), &rid).build();
            let target = if kind == "muc_pm" { conv_key } else { bare.as_str() };
            let _ = send_meta(w, store, cfg, target, vec![received], false).await;
        }
    }

    // Retracted before it got here (see the XEP-0424 branch): keep it as a tombstone - so paging
    // the same archive range again dedups against it - without notifying or counting it unread.
    let marker_ids: Vec<String> =
        [origin_id.clone(), stanza_id.clone(), remote_id.clone()].into_iter().flatten().collect();
    let marker_refs: Vec<&str> = marker_ids.iter().map(String::as_str).collect();
    let sender_dir = if own_side { "out" } else { direction.as_str() };
    let pre_retracted = !marker_ids.is_empty()
        && store
            .take_pending_retraction(conv, &marker_refs, sender_dir, occupant_id.as_deref(), fingerprint.as_deref())
            .await?;

    let new_msg = NewMessage {
        conversation_id: conv,
        stanza_id,
        origin_id,
        counterpart: counterpart_full,
        direction,
        body: Some(body),
        encryption: encryption.into(),
        reply_to,
        omemo_fingerprint: fingerprint,
        attachment,
        occupant_id,
        timestamp: ts,
        thread: content.get_child("thread", NS_CLIENT).map(|t| t.text()).filter(|s| !s.is_empty()),
        // XEP-0393: from the SCE content for OMEMO2, else from the stanza itself
        unstyled: content.get_child("unstyled", crate::xeps::styling::NS_STYLING).is_some(),
        ephemeral_timer: message_timer.unwrap_or(0),
    };
    if pre_retracted {
        tracing::debug!(?marker_ids, "storing a message that was retracted before it arrived");
        if let Some(mid) = store.insert_message(&new_msg).await? {
            if let Some(rid) = &remote_id {
                store.set_remote_id(mid, rid).await?;
            }
            let old = store.retract_message_id(mid).await?;
            let _ = events.send(Event::MessageRetracted {
                account_id: cfg.account_id, conversation_id: conv, message_id: mid, body: old.body, attachment: old.attachment,
            }).await;
        } else {
            // Already stored (e.g. our own message, whose room stanza-id the retraction addressed
            // before this reflection brought it): retract that copy - if it is this sender's,
            // under the same rules as a live retraction.
            for id in &marker_refs {
                let found = find_own_or_sender(
                    store, cfg, conv, id, kind, own_side,
                    new_msg.occupant_id.as_deref(), new_msg.omemo_fingerprint.as_deref(),
                ).await?;
                if let Some(mid) = found {
                    let old = store.retract_message_id(mid).await?;
                    let _ = events.send(Event::MessageRetracted {
                        account_id: cfg.account_id, conversation_id: conv, message_id: mid, body: old.body, attachment: old.attachment,
                    }).await;
                    break;
                }
            }
        }
        return Ok(());
    }

    // A location message that starts a live share (monocles Android; PQ OMEMO2 only).
    let live_start = new_msg
        .body
        .as_deref()
        .and_then(|b| super::live_location::start_for(encryption, &content, b, unix_seconds(&new_msg.timestamp)))
        .map(|start| (start, omemo_sender_bare.clone()));
    persist_and_emit_with_remote_id(
        store, cfg, events, conv,
        new_msg,
        remote_id.as_deref(),
        live_start,
        /*bump_unread=*/ direction == Direction::In && live,
        live,
        mentioned,
        reply_to_me,
    ).await
}

// ============================ helpers ======================================

/// XEP-0461 + XEP-0428: a reply carries a fallback `> quoted…` prefix in its body, marked by
/// `<fallback for='urn:xmpp:reply:0'><body start=.. end=../></fallback>`. We render the quote
/// from the referenced message, so strip that fallback range from the displayed body (matching
/// monocles Android). `start`/`end` are codepoint offsets; a missing `<body>` range means the
/// whole body is fallback.
fn strip_reply_fallback(content: &Element, body: &str) -> String {
    strip_fallback_for(content, body, NS_REPLY)
}

/// Strip the body span marked by `<fallback for='for_ns'><body start=.. end=..></fallback>`
/// (XEP-0428). `start`/`end` are codepoint offsets; a missing `<body>` range means the whole
/// body is fallback. Shared by the reply-quote prefix and the OOB file-URL span (caption).
fn strip_fallback_for(content: &Element, body: &str, for_ns: &str) -> String {
    for fb in content.children().filter(|c| c.name() == "fallback" && c.ns() == NS_FALLBACK) {
        if fb.attr("for") != Some(for_ns) {
            continue;
        }
        let Some(range) = fb.children().find(|c| c.name() == "body") else {
            return String::new(); // no range → entire body is the fallback
        };
        let chars: Vec<char> = body.chars().collect();
        let start = range.attr("start").and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        let end = range.attr("end").and_then(|s| s.parse::<usize>().ok()).unwrap_or(chars.len());
        if start <= end && end <= chars.len() {
            let mut out: String = chars[..start].iter().collect();
            out.extend(&chars[end..]);
            return out;
        }
    }
    body.to_string()
}

/// Extract a file-share URL from an `<x xmlns='jabber:x:oob'><url>…</url></x>` element inside
/// the (already-decrypted) content. Android places this inside the SCE envelope for captioned
/// OMEMO2 files, and on the outer stanza for plaintext ones.
fn oob_file_url(content: &Element) -> Option<String> {
    let url = content
        .get_child("x", NS_OOB)?
        .get_child("url", NS_OOB)?
        .text();
    let url = url.trim();
    if url.is_empty() { None } else { Some(url.to_string()) }
}

/// Build the JSON stored in the `attachment` column for a file URL (mime guessed from the name).
fn attachment_json(url: &str) -> String {
    let name = url.rsplit('/').next().unwrap_or("");
    let name = name.split(['?', '#']).next().unwrap_or(name);
    let mime = crate::xeps::http_upload::guess_mime(name);
    serde_json::json!({ "url": url, "mime": mime }).to_string()
}

/// Every file described by XEP-0447 `<file-sharing/>` elements in `content`, in order.
///
/// Read from `content` only — for an OMEMO2 message that is the decrypted SCE envelope, so a
/// `<file-sharing/>` smuggled onto the outer stanza by the server or an attacker is never seen
/// here. That is deliberate and matches the sending client: the sources carry the `aesgcm://`
/// URL whose fragment is the file key, so this element only ever exists encrypted (or in a
/// plaintext chat, where the whole stanza is in the clear anyway).
///
/// Each entry is `{url, mime, name, size?, width?, height?, duration?}`; files without a usable
/// source are skipped.
fn sfs_files(content: &Element) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for sharing in content.children().filter(|c| c.name() == "file-sharing" && c.ns() == NS_SFS) {
        let url = sharing
            .get_child("sources", NS_SFS)
            .and_then(|s| s.get_child("url-data", NS_URL_DATA))
            .and_then(|u| u.attr("target"))
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let Some(url) = url else { continue };
        let meta = sharing.get_child("file", NS_FILE_META);
        let text = |name: &str| {
            meta.and_then(|m| m.get_child(name, NS_FILE_META))
                .map(|e| e.text())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        };
        let number = |name: &str| text(name).and_then(|t| t.parse::<i64>().ok());
        // Fall back to the URL's last path segment / a guess from it, the way a caption-less
        // single file already arrives — Android always sends both, other clients may not.
        let url_name = {
            let n = url.rsplit('/').next().unwrap_or("");
            n.split(['?', '#']).next().unwrap_or(n).to_string()
        };
        let name = text("name").unwrap_or_else(|| url_name.clone());
        let mime = text("media-type")
            .unwrap_or_else(|| crate::xeps::http_upload::guess_mime(&name).to_string());
        let mut entry = serde_json::json!({ "url": url, "mime": mime, "name": name });
        let obj = entry.as_object_mut().expect("json object");
        for (key, value) in [
            ("size", number("size")),
            ("width", number("width")),
            ("height", number("height")),
            // XEP-0446 <length/> is milliseconds.
            ("duration", number("length")),
        ] {
            if let Some(v) = value.filter(|v| *v > 0) {
                obj.insert(key.to_string(), serde_json::json!(v));
            }
        }
        out.push(entry);
    }
    out
}

/// The `attachment` column value for a message carrying `files`. The first file's `url`/`mime`
/// stay at the top level so everything that already reads a single attachment keeps working;
/// `files` carries all of them for the multi-file renderer.
fn attachment_json_files(files: &[serde_json::Value]) -> Option<String> {
    let first = files.first()?;
    Some(
        serde_json::json!({
            "url": first.get("url").cloned().unwrap_or_default(),
            "mime": first.get("mime").cloned().unwrap_or_default(),
            "files": files,
        })
        .to_string(),
    )
}

/// Remove the shared files' own URLs from `body`, leaving the caption. A safety net for senders
/// that describe their files but mark no fallback span: the URLs would otherwise show as text
/// beside the very files they point at. A caption that *is* one of the upload URLs carries no
/// information, so nothing is lost.
fn strip_file_urls(body: &str, files: &[serde_json::Value]) -> String {
    let mut out = body.to_string();
    for url in files.iter().filter_map(|f| f.get("url").and_then(|u| u.as_str())) {
        if out.contains(url) {
            out = out.replace(url, "");
        }
    }
    if out == body {
        return out;
    }
    out.trim().to_string()
}

/// Remove every `<fallback>` body span of the given namespaces from `body`.
///
/// [`strip_fallback_for`] handles one span, which is all a single file needs. A multi-file
/// message appends one URL per file and marks each of them — twice over, once for
/// `jabber:x:oob` and once for `urn:xmpp:sfs:0` — so the spans have to be collected, merged
/// (the two namespaces mark the *same* ranges) and cut from the end, or every removal would
/// invalidate the offsets of the ones after it.
fn strip_fallback_spans(content: &Element, body: &str, for_ns: &[&str]) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for fb in content.children().filter(|c| c.name() == "fallback" && c.ns() == NS_FALLBACK) {
        if !fb.attr("for").is_some_and(|f| for_ns.contains(&f)) {
            continue;
        }
        let Some(range) = fb.children().find(|c| c.name() == "body") else {
            return String::new(); // no range → the entire body is the fallback
        };
        let start = range.attr("start").and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        let end = range.attr("end").and_then(|s| s.parse::<usize>().ok()).unwrap_or(chars.len());
        if start <= end && end <= chars.len() {
            spans.push((start, end));
        }
    }
    if spans.is_empty() {
        return body.to_string();
    }
    spans.sort_unstable();
    // Merge overlapping/duplicate spans so a range marked by both namespaces is cut once.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let mut out = chars;
    for (start, end) in merged.into_iter().rev() {
        out.drain(start..end);
    }
    out.into_iter().collect::<String>().trim().to_string()
}

/// A file share to put on the wire: the URL plus, when a caption precedes it in the body, the
/// codepoint span of the URL so the receiver can strip it (XEP-0066 OOB + XEP-0428 fallback).
struct FileWire<'a> {
    url: &'a str,
    fallback_span: Option<(usize, usize)>,
}

/// Build the `<x xmlns='jabber:x:oob'><url></x>` (and, for a caption, the `<fallback for='oob'>`)
/// elements. Used both directly (plaintext outer stanza) and serialized into the SCE envelope
/// (OMEMO2), so both clients agree on one wire shape (matches monocles Android).
fn build_file_oob(f: &FileWire) -> Vec<Element> {
    let mut v = vec![Element::builder("x", NS_OOB)
        .append(Element::builder("url", NS_OOB).append(f.url).build())
        .build()];
    if let Some((start, end)) = f.fallback_span {
        v.push(
            Element::builder("fallback", NS_FALLBACK)
                .attr(crate::ncname("for"), NS_OOB)
                .append(
                    Element::builder("body", NS_FALLBACK)
                        .attr(crate::ncname("start"), start.to_string())
                        .attr(crate::ncname("end"), end.to_string())
                        .build(),
                )
                .build(),
        );
    }
    v
}

fn enc_str(e: Encryption) -> &'static str {
    match e {
        Encryption::None => "none",
        Encryption::Omemo2 => "omemo2",
    }
}

/// Whether `body` mentions `nick` at a word boundary — mirroring monocles Android's highlight
/// pattern `(?<=^|\s)nick(?=\s|$|\p{Punct})`: the nick must start at the beginning or after
/// whitespace, and be followed by whitespace, end-of-text, or punctuation. Case-sensitive,
/// like the Android client.
fn mentions_nick(body: &str, nick: &str) -> bool {
    if nick.is_empty() {
        return false;
    }
    let mut from = 0;
    while let Some(off) = body[from..].find(nick) {
        let idx = from + off;
        let before_ok = idx == 0
            || body[..idx].chars().next_back().map(|c| c.is_whitespace()).unwrap_or(true);
        let after = &body[idx + nick.len()..];
        let after_ok = after
            .chars()
            .next()
            .map(|c| c.is_whitespace() || c.is_ascii_punctuation())
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        from = idx + 1;
    }
    false
}

/// Direction of a message relative to us: from our own bare JID ⇒ outgoing.
fn direction_of(msg: &Element, our_bare: &str) -> Direction {
    let from = msg.attr("from").unwrap_or_default();
    let from_bare = from.split('/').next().unwrap_or(from);
    if from_bare.eq_ignore_ascii_case(our_bare) {
        Direction::Out
    } else {
        Direction::In
    }
}

/// XEP-0203 delay stamp on an element (or its `<forwarded>` wrapper).
fn delay_stamp(el: &Element) -> Option<String> {
    el.get_child("delay", NS_DELAY)
        .and_then(|d| d.attr("stamp").map(str::to_string))
}

/// Reference time the SCE `<time>` affix is checked against (proto-XEP §4.6.2).
///
/// Deliberately NOT the timestamp we store for display: that one honours the sender's own
/// `<delay/>`, which is right for ordering and wrong here. A peer replaying an old ciphertext
/// can attach a `<delay/>` matching the stamp sealed inside the envelope and thereby move the
/// reference onto the replay itself, neutralising the check. Only an intermediary's delay may
/// move it:
///
/// * MAM and carbons (`live == false`) already carry a server-attested stamp (the delay inside
///   `<forwarded>`) or fall back to now — take `stored_ts` as-is.
/// * Groupchat history replay is the acknowledged exception: the room's delay carries the room's
///   JID, which an occupant can forge, but rejecting it would destroy legitimate backlog.
/// * Any other live stanza: accept a `<delay/>` only when it names someone other than the sender
///   (offline storage stamps the server's JID), otherwise use the receive time.
fn sce_time_reference(msg: &Element, live: bool, stored_ts: &str) -> String {
    if !live || msg.attr("type") == Some("groupchat") {
        return stored_ts.to_string();
    }
    let sender_bare = msg
        .attr("from")
        .map(|f| f.split('/').next().unwrap_or(f).to_ascii_lowercase());
    for d in msg.children().filter(|c| c.is("delay", NS_DELAY)) {
        let Some(stamp) = d.attr("stamp") else { continue };
        // Sender-asserted (or unattributed) delays carry no weight here.
        let Some(f) = d.attr("from") else { continue };
        let f_bare = f.split('/').next().unwrap_or(f).to_ascii_lowercase();
        if Some(&f_bare) == sender_bare.as_ref() {
            continue;
        }
        return stamp.to_string();
    }
    crate::xeps::rfc3339_now()
}

async fn fetch_row(store: &Store, conv: i64, message_id: i64) -> Option<mxc_store::MessageRow> {
    store
        .recent_messages(conv, 200)
        .await
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.id == message_id))
}

/// Insert a message (dedup-aware), bump unread if asked, and emit the UI events.
fn ephemeral_element(seconds: i64) -> Element {
    Element::builder("ephemeral", NS_EPHEMERAL)
        .attr(crate::ncname("timer"), seconds.to_string())
        .build()
}

/// The timer (seconds, > 0) stamped on a message, read from where its body is read.
fn ephemeral_stamp(content: &Element) -> Option<i64> {
    content
        .get_child("ephemeral", NS_EPHEMERAL)
        .and_then(|e| e.attr("timer"))
        .and_then(|t| t.trim().parse::<i64>().ok())
        .and_then(mxc_store::ephemeral::sane_timer)
        .filter(|t| *t > 0)
}

/// Whether what a stanza carries changes the chat's timer setting, and to what (0 = off).
///
/// In a PQ OMEMO2 chat only an explicit change counts: `<i-want-out/>`, or an `<ephemeral/>`
/// that comes on its own. The stamp on a message is that message's timer and nothing more, so
/// a client that only stamps its messages cannot move our setting and nothing has to be guessed
/// from a stamp being there or not. (All of it is read from the decrypted envelope; what is
/// sent unencrypted in such a chat never gets here.)
///
/// In an unencrypted chat this follows monocles Android's cleartext behaviour: a stamp on a
/// message sets the timer as well.
///
/// `with_content`: the envelope carries more than the timer control (see
/// [`is_timer_change_only`]).
fn timer_setting_change(encrypted: bool, with_content: bool, stamp: Option<i64>, wants_out: bool) -> Option<i64> {
    if wants_out {
        return Some(0);
    }
    match stamp {
        Some(seconds) if !encrypted || !with_content => Some(seconds),
        _ => None,
    }
}

/// Whether `content` (a decrypted PQ OMEMO2 envelope) is a disappearing-message timer change
/// and nothing else: at least one `<ephemeral/>` or `<i-want-out/>`, and besides those at most
/// an empty `<body/>`. Anything more - a WebXDC update, a reaction, a file, text - is a message
/// that merely carries the sender's timer for itself. Same rule as monocles Android's
/// `MessageParser.isTimerChangeOnly`.
fn is_timer_change_only(content: &Element) -> bool {
    let mut control = false;
    for child in content.children() {
        if child.ns() == NS_EPHEMERAL {
            control |= matches!(child.name(), "ephemeral" | "i-want-out");
        } else if child.name() == "body" {
            if !child.text().is_empty() {
                return false;
            }
        } else {
            return false;
        }
    }
    control
}

/// Conversation metadata that is only believed when it arrives encrypted in a PQ OMEMO2 chat.
fn is_unauthenticated_metadata(el: &Element) -> bool {
    el.ns() == NS_CHATSTATES
        || (el.name() == "received" && (el.ns() == NS_RECEIPTS || el.ns() == NS_MARKERS))
        || (el.name() == "displayed" && el.ns() == NS_MARKERS)
        || el.ns() == NS_REACTIONS
        || el.ns() == NS_EPHEMERAL
        || (el.name() == "x" && el.ns() == super::webxdc::NS_WEBXDC)
        || el.ns() == super::live_location::NS_LIVE_LOCATION
}

/// `content` without the elements of [`is_unauthenticated_metadata`].
fn strip_unauthenticated_metadata(mut content: Element) -> Element {
    let unwanted: Vec<(String, String)> = content
        .children()
        .filter(|c| is_unauthenticated_metadata(c))
        .map(|c| (c.name().to_string(), c.ns()))
        .collect();
    for (name, ns) in unwanted {
        tracing::debug!(%name, "ignoring unencrypted metadata in a PQ OMEMO2 chat");
        // one per listed element: remove_child takes the first match each time
        let _ = content.remove_child(name.as_str(), ns.as_str());
    }
    content
}

/// Unix seconds of an RFC 3339 timestamp; now, if it does not parse.
fn unix_seconds(rfc3339: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|t| t.timestamp())
        .unwrap_or_else(|_| chrono::Utc::now().timestamp())
}

/// Change a chat's disappearing-message timer (0 = off) and tell the contact. In a PQ OMEMO2
/// chat the announcement is encrypted like all other chat metadata; otherwise it is the
/// cleartext control message monocles Android uses.
pub async fn set_ephemeral_timer(
    w: &Writer,
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    conversation_id: i64,
    to: &str,
    seconds: i64,
) -> anyhow::Result<()> {
    let seconds = mxc_store::ephemeral::sane_timer(seconds).unwrap_or(0);
    if store.conversation_kind(cfg.account_id, to).await?.as_deref() != Some("chat") {
        anyhow::bail!("Disappearing messages are only available in direct chats");
    }
    // The user's choice always applies and is always announced, even when our value already
    // matches: another of our devices or the contact may hold a different one (a change it
    // missed), and only an explicit change brings them back in line. In a PQ OMEMO2 chat
    // send_meta encrypts it, so repeating it reveals nothing.
    store
        .set_conversation_ephemeral_timer_local(conversation_id, seconds, chrono::Utc::now().timestamp())
        .await?;
    let control = if seconds > 0 {
        ephemeral_element(seconds)
    } else {
        Element::builder("i-want-out", NS_EPHEMERAL).build()
    };
    send_meta(w, store, cfg, to, vec![control], true).await?;
    let _ = events
        .send(Event::EphemeralTimerChanged { account_id: cfg.account_id, conversation_id, seconds })
        .await;
    Ok(())
}

/// Delete the messages whose timer has run out and tell the UI.
pub async fn expire_due(store: &Store, events: &Sender<Event>) {
    let expired = match store.take_expired(chrono::Utc::now().timestamp()).await {
        Ok(expired) => expired,
        Err(e) => {
            tracing::warn!(error = %e, "expiring messages failed");
            return;
        }
    };
    for gone in expired {
        let _ = events
            .send(Event::MessageExpired {
                account_id: gone.account_id,
                conversation_id: gone.conversation_id,
                message_id: gone.message_id,
                body: gone.body,
                attachment: gone.attachment,
            })
            .await;
    }
}

async fn persist_and_emit(
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    conv: i64,
    msg: NewMessage,
    bump_unread: bool,
    live: bool,
    mentioned: bool,
    reply_to_me: bool,
) -> anyhow::Result<()> {
    persist_and_emit_with_remote_id(store, cfg, events, conv, msg, None, None, bump_unread, live, mentioned, reply_to_me)
        .await
}

/// [`persist_and_emit`] for a message that reached us over the wire: also records the sender's
/// stanza `id` as an edit target (see `Store::set_remote_id`), and marks one of our own (a sent
/// carbon, our room reflection of another device's message) as sent.
async fn persist_and_emit_with_remote_id(
    store: &Store,
    cfg: &AccountConfig,
    events: &Sender<Event>,
    conv: i64,
    msg: NewMessage,
    remote_id: Option<&str>,
    // the live share this message starts, and its sender (crypto sender's bare JID)
    live_start: Option<(super::live_location::LiveStart, String)>,
    bump_unread: bool,
    live: bool,
    mentioned: bool,
    reply_to_me: bool,
) -> anyhow::Result<()> {
    if let Some(id) = store.insert_message(&msg).await? {
        if let Some(rid) = remote_id {
            store.set_remote_id(id, rid).await.ok();
        }
        if msg.direction == Direction::Out {
            store.mark_received_own_sent(id).await.ok();
        }
        // File caption metadata isn't part of the INSERT (compile-time-checked) statement;
        // attach it now so the row fetched + emitted below already carries it.
        if let Some(att) = &msg.attachment {
            store.set_attachment(id, att).await.ok();
        }
        if msg.unstyled {
            store.set_unstyled(id).await.ok();
        }
        // A timed message of ours counts down from when it was sent; one of theirs from when
        // it is read (Store::start_expiry_on_read).
        if msg.ephemeral_timer > 0 {
            let expire_at = (msg.direction == Direction::Out)
                .then(|| unix_seconds(&msg.timestamp) + msg.ephemeral_timer);
            store.set_message_ephemeral(id, msg.ephemeral_timer, expire_at).await.ok();
        }
        if bump_unread {
            store.bump_unread(conv).await.ok();
        }
        // before MessageStored, so the first render already shows it as live
        if let Some((start, sender)) = &live_start {
            store.start_live_location(id, conv, &start.session_id, sender, start.expires).await.ok();
        }
        if let Some(row) = fetch_row(store, conv, id).await {
            let _ = events.send(Event::MessageStored {
                account_id: cfg.account_id, conversation_id: conv, message: row, live,
                mentioned, reply_to_me,
            }).await;
        }
        if let Ok(items) = store.conversations(cfg.account_id).await {
            let _ = events.send(Event::ConversationsUpdated { account_id: cfg.account_id, items }).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod reply_fallback_tests {
    use super::strip_reply_fallback;
    use minidom::Element;

    fn content(fallback: &str) -> Element {
        format!(
            "<message xmlns='jabber:client'><reply xmlns='urn:xmpp:reply:0' id='m1'/>{fallback}</message>"
        )
        .parse()
        .unwrap()
    }

    /// The reply fallback (here a sticker URL with key) is never stored.
    #[test]
    fn reply_fallback_is_stripped() {
        let quote = "> aesgcm://up.example/s.webp#00ff\n\n";
        let body = format!("{quote}nice");
        let end = quote.chars().count();
        let ranged = content(&format!(
            "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'>\
             <body start='0' end='{end}'/></fallback>"
        ));
        assert_eq!(strip_reply_fallback(&ranged, &body), "nice");
        // no range: the whole body is the fallback
        let whole = content(
            "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body/></fallback>",
        );
        assert_eq!(strip_reply_fallback(&whole, &body), "");
    }
}

#[cfg(test)]
mod sticker_tests {
    use super::is_shortcode_only;

    #[test]
    fn shortcode_only_detection() {
        assert!(is_shortcode_only(""));
        assert!(is_shortcode_only(":racoon_silly2:"));
        assert!(is_shortcode_only("  :a:  :b-c:  "));
        assert!(!is_shortcode_only("hello"));
        assert!(!is_shortcode_only(":a: and text"));
        assert!(!is_shortcode_only("cid:sha-256+ab@bob.xmpp.org"));
    }
}

#[cfg(test)]
mod sce_binding_tests {
    use super::check_sce_binding;
    use mxc_omemo::sce::Envelope;

    fn env(time: Option<String>) -> Envelope {
        Envelope::new("hi", "alice@x", "bob@y", time, "")
    }

    #[test]
    fn valid_time_passes() {
        let now = crate::xeps::rfc3339_now();
        assert!(check_sce_binding(&env(Some(now.clone())), "alice@x", Some("bob@y"), Some(&now)).is_ok());
    }

    #[test]
    fn missing_time_rejected() {
        let now = crate::xeps::rfc3339_now();
        let e = check_sce_binding(&env(None), "alice@x", Some("bob@y"), Some(&now));
        assert!(e.unwrap_err().contains("missing required <time>"));
    }

    #[test]
    fn unparseable_time_rejected() {
        let now = crate::xeps::rfc3339_now();
        let e = check_sce_binding(&env(Some("not-a-timestamp".into())), "alice@x", Some("bob@y"), Some(&now));
        assert!(e.unwrap_err().contains("unparseable"));
    }

    #[test]
    fn future_time_rejected() {
        let future = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
        let now = crate::xeps::rfc3339_now();
        assert!(check_sce_binding(&env(Some(future)), "alice@x", Some("bob@y"), Some(&now)).is_err());
    }

    #[test]
    fn stale_ciphertext_replayed_as_live_rejected() {
        // SCE stamp is 30 days old but the stanza claims to be sent now → replay.
        let old = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        let now = crate::xeps::rfc3339_now();
        assert!(check_sce_binding(&env(Some(old)), "alice@x", Some("bob@y"), Some(&now)).is_err());
    }

    #[test]
    fn old_mam_message_passes() {
        // Both the SCE stamp and the stanza (delay) stamp are equally old → legitimate MAM.
        let old = (chrono::Utc::now() - chrono::Duration::days(365)).to_rfc3339();
        assert!(check_sce_binding(&env(Some(old.clone())), "alice@x", Some("bob@y"), Some(&old)).is_ok());
    }
}

#[cfg(test)]
mod sce_time_reference_tests {
    use super::sce_time_reference;
    use minidom::Element;

    fn msg(msg_type: &str, delay: &str) -> Element {
        format!(
            "<message xmlns='jabber:client' type='{msg_type}' from='alice@x/phone' to='bob@y'>{delay}</message>"
        )
        .parse()
        .expect("parse")
    }

    fn old() -> String {
        (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339()
    }

    #[test]
    fn sender_asserted_delay_is_ignored_on_live_stanza() {
        // The replay vector: the peer backdates their own stanza to match the stamp sealed
        // inside the replayed envelope. The reference must stay at the receive time.
        let old = old();
        let d = format!("<delay xmlns='urn:xmpp:delay' from='alice@x' stamp='{old}'/>");
        let r = sce_time_reference(&msg("chat", &d), true, &old);
        assert_ne!(r, old, "sender's own delay must not move the reference");
    }

    #[test]
    fn unattributed_delay_is_ignored_on_live_stanza() {
        let old = old();
        let d = format!("<delay xmlns='urn:xmpp:delay' stamp='{old}'/>");
        assert_ne!(sce_time_reference(&msg("chat", &d), true, &old), old);
    }

    #[test]
    fn server_delay_is_honoured_on_live_stanza() {
        // Offline storage: the delay names the server, not the sender → legitimately old.
        let old = old();
        let d = format!("<delay xmlns='urn:xmpp:delay' from='x' stamp='{old}'/>");
        assert_eq!(sce_time_reference(&msg("chat", &d), true, &old), old);
    }

    #[test]
    fn groupchat_history_keeps_the_stanza_timestamp() {
        let old = old();
        let d = format!("<delay xmlns='urn:xmpp:delay' from='room@conf' stamp='{old}'/>");
        assert_eq!(sce_time_reference(&msg("groupchat", &d), true, &old), old);
    }

    #[test]
    fn mam_and_carbons_keep_the_stanza_timestamp() {
        let old = old();
        assert_eq!(sce_time_reference(&msg("chat", ""), false, &old), old);
    }
}

#[cfg(test)]
mod file_caption_tests {
    use super::*;

    /// Shared files go out under a random name; only the extension is kept, so receivers still
    /// know the type.
    #[test]
    fn wire_names_are_random_and_keep_only_the_extension() {
        let a = wire_file_name(Some("pdf"));
        let b = wire_file_name(Some("pdf"));
        let (stem, ext) = a.rsplit_once('.').unwrap();
        assert_eq!(ext, "pdf");
        assert_eq!(stem.len(), 32);
        assert!(stem.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        let bare = wire_file_name(None);
        assert_eq!(bare.len(), 32);
        assert!(!bare.contains('.'));
    }

    #[test]
    fn only_plain_extensions_are_kept() {
        assert_eq!(safe_extension("Passport scan Anna.PDF").as_deref(), Some("pdf"));
        assert_eq!(safe_extension("backup.tar.gz").as_deref(), Some("gz"));
        assert_eq!(safe_extension("x.verylong"), None);
        assert_eq!(safe_extension("x.p-f"), None);
        assert_eq!(safe_extension("noext"), None);
        assert_eq!(safe_extension(".bashrc"), None);
        assert_eq!(safe_extension("trailing."), None);
    }

    fn jpeg_with_gps() -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8];
        let mut exif = b"Exif\0\0MM\x00\x2A\x00\x00\x00\x08\x00\x00".to_vec();
        exif.extend_from_slice(b"GPS-SECRET");
        j.extend_from_slice(&[0xFF, 0xE1]);
        j.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        j.extend_from_slice(&exif);
        j.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01]);
        j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x01, 0x12, 0xFF, 0x00, 0x34]);
        j.extend_from_slice(&[0xFF, 0xD9]);
        j
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// A photo loses its location and device data before it is shared; what cannot be cleaned
    /// but is no photo/video format we handle goes out unchanged; a photo that cannot be
    /// cleaned is not sent at all.
    #[test]
    fn shared_photos_lose_their_metadata() {
        // The type comes from the content even when the name says otherwise.
        let (out, mime) = strip_for_sharing(jpeg_with_gps(), "application/octet-stream").unwrap();
        assert_eq!(mime, "image/jpeg");
        assert!(out.starts_with(&[0xFF, 0xD8]));
        assert!(!contains(&out, b"GPS-SECRET"));
        assert!(!contains(&out, b"Exif"));

        let text = b"just some notes".to_vec();
        let (out, mime) = strip_for_sharing(text.clone(), "text/plain").unwrap();
        assert_eq!((out, mime.as_str()), (text, "text/plain"));

        // A HEIC photo cannot be cleaned here; like on Android it goes out as it is (and is
        // not mistaken for an MP4 video, whose cleaner would refuse it).
        let heic = b"\0\0\0\x18ftypheic\0\0\0\0mif1heic".to_vec();
        let (out, mime) = strip_for_sharing(heic.clone(), "application/octet-stream").unwrap();
        assert_eq!((out, mime.as_str()), (heic, "image/heic"));

        // Only a start-of-image marker: recognised as JPEG, cannot be cleaned, not sent.
        assert!(strip_for_sharing(vec![0xFF, 0xD8, 0xFF], "image/jpeg").is_err());
    }

    /// Others see the random name, the user's own chat the real one.
    #[test]
    fn the_real_name_stays_in_the_own_chat() {
        let file = SharedFile {
            bytes: vec![1, 2, 3],
            wire_name: "0123456789abcdef0123456789abcdef.pdf".into(),
            local_name: "Passport scan Anna.pdf".into(),
            mime: "application/pdf".into(),
        };
        let uploaded = vec![file.described("aesgcm://up.example/s/x#00")];
        let wire = file_sharing_element(&uploaded[0], None).unwrap();
        let wire_xml = String::from(&wire);
        assert!(wire_xml.contains("0123456789abcdef0123456789abcdef.pdf"));
        assert!(!wire_xml.contains("Passport"));
        let local = local_attachment_files(&uploaded);
        assert_eq!(local[0]["name"], "Passport scan Anna.pdf");
        assert!(local[0].get("local_name").is_none());
    }

    /// A PQ OMEMO2 file is uploaded under a random name without extension...
    #[test]
    fn omemo2_upload_name_says_nothing_about_the_file() {
        let a = crate::xeps::http_upload::opaque_upload_name();
        let b = crate::xeps::http_upload::opaque_upload_name();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert_eq!(crate::xeps::http_upload::OPAQUE_MIME, "application/octet-stream");
    }

    /// ...so a single file is described the way several are: one <file-sharing/> with its name,
    /// type, size and source, and the URL span marked as a fallback for both OOB and SFS - the
    /// format monocles Android reads (and itself sends for every OMEMO2 file).
    #[test]
    fn single_described_file_carries_name_type_and_source() {
        let url = "aesgcm://up.example/s/0123456789abcdef0123456789abcdef#00ff";
        let files = vec![described_file(url, "photo.jpg", "image/jpeg", 1234)];
        let (body, spans) = build_multi_file_body(None, &[url]);
        assert_eq!(body, url);
        let payloads = build_multi_file_payloads(&files, &spans, "msg-1");
        let fallbacks: Vec<_> = payloads.iter().filter(|e| e.name() == "fallback").collect();
        assert_eq!(fallbacks.len(), 2);
        let sharing = payloads.iter().find(|e| e.name() == "file-sharing" && e.ns() == NS_SFS).unwrap();
        let meta = sharing.get_child("file", NS_FILE_META).unwrap();
        let text = |name: &str| meta.get_child(name, NS_FILE_META).map(|e| e.text());
        assert_eq!(text("name").as_deref(), Some("photo.jpg"));
        assert_eq!(text("media-type").as_deref(), Some("image/jpeg"));
        assert_eq!(text("size").as_deref(), Some("1234"));
        let target = sharing
            .get_child("sources", NS_SFS)
            .and_then(|s| s.get_child("url-data", NS_URL_DATA))
            .and_then(|u| u.attr("target"));
        assert_eq!(target, Some(url));
        // And the receive side of this client reads it back with its type.
        let content: Element = format!(
            "<content xmlns='{NS_CLIENT}'><body>{url}</body>{}</content>",
            String::from(sharing)
        )
        .parse()
        .unwrap();
        let parsed = sfs_files(&content);
        assert_eq!(parsed[0]["mime"], "image/jpeg");
        assert_eq!(parsed[0]["name"], "photo.jpg");
    }

    /// A shared WebXDC app is described without an id (one file) but with its type.
    #[test]
    fn webxdc_description_has_the_app_type() {
        let url = "aesgcm://up.example/s/ff#00";
        let el = file_sharing_element(&described_file(url, "chess.xdc", WEBXDC_MIME, 10), None).unwrap();
        assert!(el.attr("id").is_none());
        let meta = el.get_child("file", NS_FILE_META).unwrap();
        assert_eq!(meta.get_child("media-type", NS_FILE_META).unwrap().text(), WEBXDC_MIME);
    }
    use minidom::Element;

    /// Re-parse SCE `content_inner` into a queryable element exactly like handle_incoming does.
    fn content_of(inner: &str) -> Element {
        format!("<content xmlns='{NS_CLIENT}'>{inner}</content>")
            .parse::<Element>()
            .expect("content parse")
    }

    #[test]
    fn captioned_file_wire_round_trips() {
        let url = "aesgcm://upload.example.com/abc/photo.jpg#deadbeef";
        let caption = "look at this 📷";
        // Sender side: body = "caption url" with the URL span marked.
        let wire_body = format!("{caption} {url}");
        let start = caption.chars().count() + 1;
        let end = start + url.chars().count();
        let file = FileWire { url, fallback_span: Some((start, end)) };
        let mut extra = String::new();
        for el in &build_file_oob(&file) {
            extra.push_str(&String::from(el));
        }
        // Wrap in the real SCE envelope and round-trip it (encryption is orthogonal).
        let env = Envelope::new(&wire_body, "a@x", "b@y", None, &extra);
        let parsed = Envelope::from_xml(&env.to_xml()).expect("env parse");
        assert_eq!(parsed.body().as_deref(), Some(wire_body.as_str()));

        // Receiver side: recover the URL and strip the fallback span to get the caption back.
        let content = content_of(&parsed.content_inner);
        assert_eq!(oob_file_url(&content).as_deref(), Some(url));
        let body = strip_fallback_for(&content, &wire_body, NS_OOB);
        assert_eq!(body, format!("{caption} "));
        // Attachment JSON carries the URL for the renderer.
        assert!(attachment_json(url).contains(url));
    }

    #[test]
    fn caption_less_file_has_no_oob() {
        // No caption → body is just the URL, no OOB element (byte-identical to legacy).
        let oob = build_file_oob(&FileWire { url: "https://x/y.png", fallback_span: None });
        assert_eq!(oob.len(), 1); // <x><url> only, no <fallback>
        let content = content_of("");
        assert_eq!(oob_file_url(&content), None);
    }

    /// One `<file-sharing/>` exactly as monocles Android serializes it.
    fn sfs_el(url: &str, name: &str, mime: &str, extra: &str) -> String {
        format!(
            "<file-sharing xmlns='{NS_SFS}' disposition='inline'>\
               <file xmlns='{NS_FILE_META}'>\
                 <name>{name}</name><media-type>{mime}</media-type>{extra}\
               </file>\
               <sources xmlns='{NS_SFS}'>\
                 <url-data xmlns='{NS_URL_DATA}' target='{url}'/>\
               </sources>\
             </file-sharing>"
        )
    }

    #[test]
    fn multi_file_message_yields_every_file_and_a_clean_caption() {
        let caption = "holiday pics";
        let urls = [
            "aesgcm://up.example.com/a/one.jpg#aa",
            "aesgcm://up.example.com/b/two.jpg#bb",
            "aesgcm://up.example.com/c/notes.pdf#cc",
        ];
        // Android's wire shape: caption, then one URL per file, each span marked as a fallback
        // for BOTH jabber:x:oob and urn:xmpp:sfs:0.
        let mut body = caption.to_string();
        let mut extra = String::new();
        for (i, url) in urls.iter().enumerate() {
            let sep = if i == 0 { " " } else { "\n" };
            let start = body.chars().count();
            body.push_str(sep);
            body.push_str(url);
            let end = body.chars().count();
            for ns in [NS_OOB, NS_SFS] {
                extra.push_str(&format!(
                    "<fallback xmlns='{NS_FALLBACK}' for='{ns}'>\
                       <body start='{start}' end='{end}'/></fallback>"
                ));
            }
        }
        extra.push_str(&sfs_el(urls[0], "one.jpg", "image/jpeg", "<size>1234</size><width>800</width><height>600</height>"));
        extra.push_str(&sfs_el(urls[1], "two.jpg", "image/jpeg", ""));
        extra.push_str(&sfs_el(urls[2], "notes.pdf", "application/pdf", "<size>99</size>"));
        // The first file is also described by <x oob>, as Android does.
        extra.push_str(&String::from(
            &build_file_oob(&FileWire { url: urls[0], fallback_span: None })[0],
        ));

        let content = content_of(&extra);
        let files = sfs_files(&content);
        assert_eq!(files.len(), 3, "one entry per <file-sharing/>");
        assert_eq!(files[0]["url"], urls[0]);
        assert_eq!(files[0]["name"], "one.jpg");
        assert_eq!(files[0]["mime"], "image/jpeg");
        assert_eq!(files[0]["size"], 1234);
        assert_eq!(files[0]["width"], 800);
        assert_eq!(files[2]["mime"], "application/pdf");
        assert!(files[1].get("size").is_none(), "absent metadata stays absent");

        // Every URL span is removed exactly once, leaving just the caption.
        assert_eq!(strip_fallback_spans(&content, &body, &[NS_OOB, NS_SFS]), caption);

        // The stored attachment keeps the single-file shape *and* the full list.
        let json = attachment_json_files(&files).expect("attachment json");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value["url"], urls[0], "first file stays readable by single-file callers");
        assert_eq!(value["files"].as_array().expect("files array").len(), 3);
    }

    #[test]
    fn file_sharing_without_a_source_is_skipped() {
        let content = content_of(&format!(
            "<file-sharing xmlns='{NS_SFS}'><file xmlns='{NS_FILE_META}'><name>x.png</name></file></file-sharing>"
        ));
        assert!(sfs_files(&content).is_empty());
        assert!(attachment_json_files(&[]).is_none());
    }

    #[test]
    fn missing_metadata_falls_back_to_the_url() {
        let url = "https://up.example.com/x/report.pdf";
        let content = content_of(&format!(
            "<file-sharing xmlns='{NS_SFS}'><sources xmlns='{NS_SFS}'>\
               <url-data xmlns='{NS_URL_DATA}' target='{url}'/></sources></file-sharing>"
        ));
        let files = sfs_files(&content);
        assert_eq!(files[0]["name"], "report.pdf");
        assert_eq!(files[0]["mime"], "application/pdf");
    }

    #[test]
    fn unmarked_urls_are_removed_from_the_caption() {
        // A sender that describes its files but marks no fallback span: the URLs must not show
        // as text next to the files they point at, and the caption must survive.
        let urls = ["https://up.example.com/a/one.jpg", "https://up.example.com/b/two.jpg"];
        let extra = format!(
            "{}{}",
            sfs_el(urls[0], "one.jpg", "image/jpeg", ""),
            sfs_el(urls[1], "two.jpg", "image/jpeg", "")
        );
        let content = content_of(&extra);
        let files = sfs_files(&content);
        let body = format!("two shots {} {}", urls[0], urls[1]);
        let body = strip_fallback_spans(&content, &body, &[NS_OOB, NS_SFS]);
        assert_eq!(strip_file_urls(&body, &files), "two shots");
    }

    #[test]
    fn multi_file_send_round_trips_through_the_receiver() {
        // Everything the sender builds, fed back through the receiving path: the caption must
        // come back clean and all three files must be described.
        let caption = "three things 🎁";
        let files = [
            serde_json::json!({"url":"aesgcm://u/1#a","mime":"image/png","name":"a.png","size":10}),
            serde_json::json!({"url":"aesgcm://u/2#b","mime":"image/png","name":"b.png","size":20}),
            serde_json::json!({"url":"aesgcm://u/3#c","mime":"application/pdf","name":"c.pdf","size":30}),
        ];
        let urls: Vec<&str> = files.iter().map(|f| f["url"].as_str().unwrap()).collect();
        let (wire_body, spans) = build_multi_file_body(Some(caption), &urls);
        assert_eq!(wire_body, format!("{caption}\n{}\n{}\n{}", urls[0], urls[1], urls[2]));

        let payloads = build_multi_file_payloads(&files, &spans, "msg-1");
        let mut inner = String::new();
        for el in &payloads {
            inner.push_str(&String::from(el));
        }
        // Through the real SCE envelope, as an OMEMO2 chat would carry it.
        let env = Envelope::new(&wire_body, "a@x", "b@y", None, &inner);
        let parsed = Envelope::from_xml(&env.to_xml()).expect("env parse");
        let content = content_of(&parsed.content_inner);

        let received = sfs_files(&content);
        assert_eq!(received.len(), 3);
        for (sent, got) in files.iter().zip(&received) {
            assert_eq!(got["url"], sent["url"]);
            assert_eq!(got["name"], sent["name"]);
            assert_eq!(got["mime"], sent["mime"]);
            assert_eq!(got["size"], sent["size"]);
        }
        let body = strip_fallback_spans(&content, &wire_body, &[NS_OOB, NS_SFS]);
        assert_eq!(strip_file_urls(&body, &received), caption);
        // No <x oob>: it would cost the first file its metadata on the Android side, where the
        // OOB element overwrites what <file-sharing/> described (see build_multi_file_payloads).
        assert_eq!(oob_file_url(&content), None);
    }

    #[test]
    fn multi_file_body_without_a_caption_starts_at_the_first_url() {
        let (body, spans) = build_multi_file_body(None, &["u1", "u2"]);
        assert_eq!(body, "u1\nu2");
        assert_eq!(spans, vec![(0, 2), (3, 5)]);
    }

    #[test]
    fn a_whole_body_fallback_still_clears_the_body() {
        let content = content_of(&format!(
            "<fallback xmlns='{NS_FALLBACK}' for='{NS_SFS}'/>"
        ));
        assert_eq!(strip_fallback_spans(&content, "anything", &[NS_SFS]), "");
    }
}

#[cfg(test)]
mod download_name_tests {
    use super::{safe_file_name, save_new_file, unique_path};

    fn scratch_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mxc-save-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn leftovers(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".part-"))
            .collect()
    }

    #[test]
    fn saves_under_the_name_without_leftovers() {
        let dir = scratch_dir();
        let path = save_new_file(&dir, "report.pdf", b"content").unwrap();
        assert_eq!(path, dir.join("report.pdf"));
        assert_eq!(std::fs::read(&path).unwrap(), b"content");
        assert!(leftovers(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn never_overwrites_an_existing_file() {
        let dir = scratch_dir();
        std::fs::write(dir.join("a.txt"), b"old").unwrap();
        let path = save_new_file(&dir, "a.txt", b"new").unwrap();
        assert_eq!(path, dir.join("a (1).txt"));
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"old");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(leftovers(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_symlink_takes_the_name_and_is_left_alone() {
        let dir = scratch_dir();
        let link = dir.join("d.txt");
        std::os::unix::fs::symlink("/nonexistent/mxc-save-test", &link).unwrap();
        let path = save_new_file(&dir, "d.txt", b"data").unwrap();
        assert_eq!(path, dir.join("d (1).txt"));
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert!(leftovers(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn gives_up_at_once_when_no_name_is_free() {
        let dir = scratch_dir();
        std::fs::write(dir.join("z.txt"), b"").unwrap();
        for n in 1..1000 {
            std::fs::write(dir.join(format!("z ({n}).txt")), b"").unwrap();
        }
        let err = save_new_file(&dir, "z.txt", b"data").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(leftovers(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_next_free_name_is_found_and_only_a_full_folder_gives_none() {
        let dir = scratch_dir();
        std::fs::write(dir.join("x.bin"), b"").unwrap();
        for n in 1..=500 {
            std::fs::write(dir.join(format!("x ({n}).bin")), b"").unwrap();
        }
        assert_eq!(unique_path(&dir, "x.bin"), Some(dir.join("x (501).bin")));
        for n in 501..1000 {
            std::fs::write(dir.join(format!("x ({n}).bin")), b"").unwrap();
        }
        assert_eq!(unique_path(&dir, "x.bin"), None);
        assert_eq!(unique_path(&dir, "other.bin"), Some(dir.join("other.bin")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_saves_with_the_same_name_keep_both() {
        let dir = scratch_dir();
        let handles: Vec<_> = (0..8u8)
            .map(|i| {
                let dir = dir.clone();
                std::thread::spawn(move || (i, save_new_file(&dir, "x.bin", &[i; 64]).unwrap()))
            })
            .collect();
        let mut paths = std::collections::HashSet::new();
        for h in handles {
            let (i, path) = h.join().unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), vec![i; 64]);
            assert!(paths.insert(path));
        }
        assert!(leftovers(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sender_file_names_cannot_escape_the_downloads_folder() {
        assert_eq!(safe_file_name("report.pdf"), "report.pdf");
        assert_eq!(safe_file_name("/home/user/.config/autostart/x.desktop"), "x.desktop");
        assert_eq!(safe_file_name("../../.bashrc"), "bashrc");
        assert_eq!(safe_file_name("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(safe_file_name(".."), "file");
        assert_eq!(safe_file_name(""), "file");
        assert_eq!(safe_file_name("a\nb\u{0}c.txt"), "abc.txt");
        let long = format!("{}.pdf", "x".repeat(500));
        let s = safe_file_name(&long);
        assert!(s.len() <= 200 && s.ends_with(".pdf"));
        let dir = std::env::temp_dir().join("mxc-dl-test");
        for name in ["/etc/passwd", "../../x", "..", "a/../../b"] {
            let p = unique_path(&dir, &safe_file_name(name)).unwrap();
            assert_eq!(p.parent(), Some(dir.as_path()), "{name}");
        }
    }
}

#[cfg(test)]
mod sender_filter_tests {
    use super::sender_filter;

    #[test]
    fn muc_edits_need_occupant_id() {
        assert_eq!(sender_filter("muc", false, Some("occ")), Some(("in", Some("occ"))));
        assert_eq!(sender_filter("muc", false, None), None);
        assert_eq!(sender_filter("muc", true, None), Some(("out", None)));
        assert_eq!(sender_filter("chat", false, None), Some(("in", None)));
        assert_eq!(sender_filter("chat", true, None), Some(("out", None)));
        assert_eq!(sender_filter("muc_pm", false, None), Some(("in", None)));
    }
}

#[cfg(test)]
mod retraction_tests {
    use super::process_payload;
    use crate::client::{AccountConfig, Writer};
    use minidom::Element;
    use mxc_store::messages::Direction;
    use mxc_store::Store;

    const ME: &str = "me@example.org";

    struct Harness {
        w: Writer,
        store: Store,
        cfg: AccountConfig,
        events: async_channel::Sender<crate::event::Event>,
        _rx: async_channel::Receiver<crate::event::Event>,
    }

    async fn harness() -> Harness {
        let store = Store::open_in_memory().await.unwrap();
        let acc = store.upsert_account(ME).await.unwrap();
        let (w, _) = Writer::for_tests();
        let (events, _rx) = async_channel::unbounded();
        Harness { w, store, cfg: AccountConfig::new(acc, ME.into(), String::new()), events, _rx }
    }

    impl Harness {
        async fn feed(&self, xml: &str, dir: Direction, mam_id: Option<&str>) {
            let msg: Element = xml.parse().unwrap();
            process_payload(
                &self.w, &self.store, &self.cfg, &self.events, &msg, dir, None,
                mam_id.is_none(), mam_id.map(str::to_string),
            )
            .await
            .unwrap();
        }
    }

    /// A groupchat message from a room we don't have creates nothing; a bodyless stanza from a
    /// stranger leaves no visible conversation; a muc#user marker doesn't make a stranger's 1:1
    /// chat a MUC-PM.
    #[tokio::test]
    async fn incoming_stanzas_dont_create_fake_or_empty_conversations() {
        let h = harness().await;
        let acc = h.cfg.account_id;
        h.feed(
            "<message xmlns='jabber:client' from='stranger@evil.example/res' to='me@example.org' type='groupchat' id='g1'>\
               <body>hi</body></message>",
            Direction::In, None,
        ).await;
        assert_eq!(h.store.conversation_kind(acc, "stranger@evil.example").await.unwrap(), None);
        h.feed(
            "<message xmlns='jabber:client' from='nobody@example.net/x' to='me@example.org' type='chat'>\
               <active xmlns='http://jabber.org/protocol/chatstates'/></message>",
            Direction::In, None,
        ).await;
        assert!(h.store.conversations(acc).await.unwrap().is_empty());
        h.feed(
            "<message xmlns='jabber:client' from='eve@example.net/res' to='me@example.org' type='chat' id='p1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><body>psst</body></message>",
            Direction::In, None,
        ).await;
        // marked as a room PM but from no room/PM we have: dropped, filed nowhere
        assert_eq!(h.store.conversation_kind(acc, "eve@example.net").await.unwrap(), None);
        assert_eq!(h.store.conversation_kind(acc, "eve@example.net/res").await.unwrap(), None);
    }

    /// After leaving a room (its row is gone), an existing private chat with an occupant still
    /// gets that occupant's messages; another occupant gets nothing filed under the room JID.
    #[tokio::test]
    async fn private_chat_survives_leaving_the_room() {
        let h = harness().await;
        let acc = h.cfg.account_id;
        let pm = h.store.conversation_id(acc, "room@muc.example.org/alice", "muc_pm").await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/alice' to='me@example.org' type='chat' id='pm1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><origin-id xmlns='urn:xmpp:sid:0' id='pm1'/><body>still here</body></message>",
            Direction::In, None,
        ).await;
        assert_eq!(h.store.message_by_marker(pm, "pm1").await.unwrap().unwrap().body.as_deref(), Some("still here"));
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/bob' to='me@example.org' type='chat' id='pm2'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><body>hi</body></message>",
            Direction::In, None,
        ).await;
        assert_eq!(h.store.conversation_kind(acc, "room@muc.example.org").await.unwrap(), None);
        assert_eq!(h.store.conversation_kind(acc, "room@muc.example.org/bob").await.unwrap(), None);
        // our own PM from another device (a sent carbon) still opens the private chat
        h.feed(
            "<message xmlns='jabber:client' from='me@example.org/phone' to='room@muc.example.org/carol' type='chat' id='pm3'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><origin-id xmlns='urn:xmpp:sid:0' id='pm3'/><body>hey</body></message>",
            Direction::Out, None,
        ).await;
        assert_eq!(
            h.store.conversation_kind(acc, "room@muc.example.org/carol").await.unwrap().as_deref(),
            Some("muc_pm")
        );
    }

    #[tokio::test]
    async fn retraction_before_its_message_tombstones_it() {
        let h = harness().await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='r1'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:message-retract:1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, Some("arch-2"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='m1'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='m1'/><body>secret</body></message>",
            Direction::In, Some("arch-1"),
        ).await;
        let conv = h.store.conversation_id(h.cfg.account_id, "peer@example.org", "chat").await.unwrap();
        let row = h.store.message_by_marker(conv, "m1").await.unwrap().unwrap();
        assert!(row.retracted);
        assert_eq!(row.body, None);
        // The fallback body of the retraction itself is never stored.
        assert!(h.store.message_by_marker(conv, "r1").await.unwrap().is_none());
    }

    /// Retracted is final: a correction arriving after the retraction neither brings the
    /// content back nor shows up as a message of its own.
    #[tokio::test]
    async fn correction_of_a_retracted_message_is_dropped() {
        let h = harness().await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='m1'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='m1'/><body>secret</body></message>",
            Direction::In, None,
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='r1'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:message-retract:1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, None,
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='c1'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='c1'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m1'/><body>secret again</body></message>",
            Direction::In, None,
        ).await;
        let conv = h.store.conversation_id(h.cfg.account_id, "peer@example.org", "chat").await.unwrap();
        let row = h.store.message_by_marker(conv, "m1").await.unwrap().unwrap();
        assert!(row.retracted);
        assert_eq!(row.body, None);
        assert!(h.store.message_by_marker(conv, "c1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pending_retraction_from_someone_else_is_ignored() {
        let h = harness().await;
        // Our own side "retracts" an id the peer will use: must not hit the peer's message.
        h.feed(
            "<message xmlns='jabber:client' from='me@example.org/desk' to='peer@example.org' type='chat' id='r1'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/></message>",
            Direction::Out, Some("arch-2"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='peer@example.org/phone' to='me@example.org' type='chat' id='m1'>\
               <body>hello</body></message>",
            Direction::In, Some("arch-1"),
        ).await;
        let conv = h.store.conversation_id(h.cfg.account_id, "peer@example.org", "chat").await.unwrap();
        let row = h.store.message_by_marker(conv, "arch-1").await.unwrap().unwrap();
        assert!(!row.retracted);
        assert_eq!(row.body.as_deref(), Some("hello"));
    }

    #[tokio::test]
    async fn muc_pm_retraction_by_stanza_id_without_origin_id() {
        let h = harness().await;
        h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        // monocles Android sends no <origin-id> on a MUC private message.
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/alice' to='me@example.org/desk' type='chat' id='pm1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><body>psst</body></message>",
            Direction::In, Some("pa1"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/alice' to='me@example.org/desk' type='chat' id='r1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='pm1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, None,
        ).await;
        let conv = h.store.conversation_id(h.cfg.account_id, "room@muc.example.org/alice", "muc_pm").await.unwrap();
        // Matched by its stanza `id` (pm1), looked up here by its archive id.
        let row = h.store.message_by_marker(conv, "pa1").await.unwrap().unwrap();
        assert!(row.retracted);
    }

    fn own_room_message(conv: i64, origin: &str) -> mxc_store::messages::NewMessage {
        mxc_store::messages::NewMessage {
            conversation_id: conv,
            stanza_id: Some(format!("sid-{origin}")),
            origin_id: Some(origin.into()),
            counterpart: "room@muc.example.org".into(),
            direction: Direction::Out,
            body: Some("mine".into()),
            encryption: "none".into(),
            reply_to: None,
            omemo_fingerprint: None,
            attachment: None,
            occupant_id: Some("occ-me".into()),
            timestamp: "2026-10-21T00:00:00Z".into(),
            thread: None,
            unstyled: false,
            ephemeral_timer: 0,
        }
    }

    /// Someone who holds our nick while we're away is not us: the room-assigned occupant id
    /// decides. They can't retract our messages, nor overwrite our occupant id.
    #[tokio::test]
    async fn impostor_under_our_nick_cannot_retract_our_message() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        h.store.insert_message(&own_room_message(room, "m1")).await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='r1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-evil'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, Some("s9"),
        ).await;
        let row = h.store.message_by_marker(room, "m1").await.unwrap().unwrap();
        assert!(!row.retracted);
        assert_eq!(h.store.muc_self_occupant(room).await.unwrap().as_deref(), Some("occ-me"));

        // Our own (another device's) retraction under our occupant id still works.
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='r2'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, Some("s10"),
        ).await;
        assert!(h.store.message_by_marker(room, "m1").await.unwrap().unwrap().retracted);
    }

    /// Only our own messages count as outgoing: a message under our nick with someone else's
    /// occupant id stays incoming (no Edit / Delete…).
    #[tokio::test]
    async fn impostor_message_under_our_nick_stays_incoming() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        for (occ, sid) in [("occ-evil", "s1"), ("occ-me", "s2")] {
            h.feed(
                &format!(
                    "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='{sid}'>\
                       <occupant-id xmlns='urn:xmpp:occupant-id:0' id='{occ}'/><body>hi</body></message>"
                ),
                Direction::In, Some(sid),
            ).await;
        }
        assert_eq!(h.store.message_by_marker(room, "s1").await.unwrap().unwrap().direction, "in");
        assert_eq!(h.store.message_by_marker(room, "s2").await.unwrap().unwrap().direction, "out");
    }

    /// An archived message under our nick, without an occupant id or real JID proving it ours
    /// (a room without XEP-0421, the nick held by someone else while we were away), is not ours:
    /// it stays incoming and can't retract our messages.
    #[tokio::test]
    async fn archived_nick_alone_does_not_make_a_message_ours() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        let mut mine = own_room_message(room, "m1");
        mine.occupant_id = None;
        h.store.insert_message(&mine).await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='x1'>\
               <body>not me</body></message>",
            Direction::In, Some("s7"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='x2'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, Some("s8"),
        ).await;
        assert_eq!(h.store.message_by_marker(room, "s7").await.unwrap().unwrap().direction, "in");
        assert!(!h.store.message_by_marker(room, "m1").await.unwrap().unwrap().retracted);

        // The same, live: the room guarantees the nick is ours right now.
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='x3'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, None,
        ).await;
        assert!(h.store.message_by_marker(room, "m1").await.unwrap().unwrap().retracted);
    }

    /// The stanza `id` is an edit target only, never a dedup key: clients may reuse ids.
    #[tokio::test]
    async fn reused_stanza_ids_do_not_drop_messages() {
        let h = harness().await;
        for (archive, body) in [("a1", "first"), ("a2", "second")] {
            h.feed(
                &format!(
                    "<message xmlns='jabber:client' from='bot@example.org/x' to='me@example.org' type='chat' id='1'>\
                       <body>{body}</body></message>"
                ),
                Direction::In, Some(archive),
            ).await;
        }
        let conv = h.store.conversation_id(h.cfg.account_id, "bot@example.org", "chat").await.unwrap();
        assert_eq!(h.store.message_by_marker(conv, "a1").await.unwrap().unwrap().body.as_deref(), Some("first"));
        assert_eq!(h.store.message_by_marker(conv, "a2").await.unwrap().unwrap().body.as_deref(), Some("second"));
    }

    #[tokio::test]
    async fn own_muc_message_from_another_device_can_be_retracted() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        // Our occupant id, as our own join presence reports it.
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        // Sent by our phone: the reflection from our nick is stored as ours (outgoing).
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='m1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/><body>oops</body></message>",
            Direction::In, Some("s1"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='r1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='s1'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, Some("s2"),
        ).await;
        let row = h.store.message_by_marker(room, "s1").await.unwrap().unwrap();
        assert!(row.retracted);
        assert_eq!(row.direction, "out");
    }

    /// A room that keeps message ids (muc#stable_id): monocles Android and Conversations send no
    /// origin-id there, and a correction names the message by its stanza `id`. It edits the
    /// message of the same occupant, and never one of someone else.
    #[tokio::test]
    async fn muc_correction_by_message_id_without_origin_id() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/alice' to='me@example.org/desk' type='groupchat' id='m1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-a'/><body>helo</body></message>",
            Direction::In, Some("s1"),
        ).await;
        // someone else cannot correct it
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/bob' to='me@example.org/desk' type='groupchat' id='c0'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-b'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m1'/><body>forged</body></message>",
            Direction::In, Some("s2"),
        ).await;
        assert_eq!(h.store.message_by_marker(room, "s1").await.unwrap().unwrap().body.as_deref(), Some("helo"));
        // its author can, and no second message appears
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/alice' to='me@example.org/desk' type='groupchat' id='c1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-a'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m1'/><body>hello</body></message>",
            Direction::In, Some("s3"),
        ).await;
        assert_eq!(h.store.message_by_marker(room, "s1").await.unwrap().unwrap().body.as_deref(), Some("hello"));
        assert!(h.store.message_by_marker(room, "s3").await.unwrap().is_none());
    }

    /// Our own room message sent from the phone and corrected there: edited here too.
    #[tokio::test]
    async fn own_muc_message_from_another_device_can_be_corrected() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='m1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/><body>tpyo</body></message>",
            Direction::In, Some("s1"),
        ).await;
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='c1'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m1'/><body>typo</body></message>",
            Direction::In, Some("s2"),
        ).await;
        assert_eq!(h.store.message_by_marker(room, "s1").await.unwrap().unwrap().body.as_deref(), Some("typo"));
        assert!(h.store.message_by_marker(room, "s2").await.unwrap().is_none());
    }

    /// Our own message from another device arrives already sent - no "waiting" clock.
    #[tokio::test]
    async fn own_message_from_another_device_is_marked_sent() {
        let h = harness().await;
        h.feed(
            "<message xmlns='jabber:client' from='me@example.org/phone' to='peer@example.org' type='chat' id='c1'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='c1'/><body>from my phone</body></message>",
            Direction::Out, None,
        ).await;
        let conv = h.store.conversation_id(h.cfg.account_id, "peer@example.org", "chat").await.unwrap();
        let row = h.store.message_by_marker(conv, "c1").await.unwrap().unwrap();
        assert_eq!((row.direction.as_str(), row.state.as_str()), ("out", "sent"));
    }

    /// Our message whose live reflection we missed has no room stanza-id yet, so a retraction
    /// addressing it (from our phone) waits - and applies when the reflection brings the id,
    /// although the reflection itself is a duplicate.
    #[tokio::test]
    async fn pending_retraction_applies_to_an_already_stored_own_message() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        let mut mine = own_room_message(room, "m5");
        mine.stanza_id = None;
        h.store.insert_message(&mine).await.unwrap();
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='r5'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='s5'/>\
               <body>[This message was retracted]</body></message>",
            Direction::In, None,
        ).await;
        assert!(!h.store.message_by_marker(room, "m5").await.unwrap().unwrap().retracted);
        h.feed(
            "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='m5'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='m5'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/><body>mine</body></message>",
            Direction::In, Some("s5"),
        ).await;
        assert!(h.store.message_by_marker(room, "m5").await.unwrap().unwrap().retracted);
    }

    /// The same for our OMEMO2 message, whose reflection this device can't decrypt: applied
    /// under the stored copy's fingerprint (or by a trusted own device), as live.
    #[tokio::test]
    async fn pending_retraction_applies_to_our_encrypted_reflection() {
        let h = harness().await;
        let room = h.store.upsert_muc(h.cfg.account_id, "room@muc.example.org", None, Some("me"), true).await.unwrap();
        h.store.set_muc_self_occupant(room, "occ-me").await.unwrap();
        for (origin, sid, pending_fp, retracted) in [("e1", "s6", "D", true), ("e2", "s7", "E", false)] {
            let mut mine = own_room_message(room, origin);
            mine.stanza_id = None;
            mine.encryption = "omemo2".into();
            mine.omemo_fingerprint = Some("D".into());
            h.store.insert_message(&mine).await.unwrap();
            h.store.add_pending_retraction(room, sid, "out", None, Some(pending_fp), false).await.unwrap();
            h.feed(
                &format!(
                    "<message xmlns='jabber:client' from='room@muc.example.org/me' to='me@example.org/desk' type='groupchat' id='{origin}'>\
                       <origin-id xmlns='urn:xmpp:sid:0' id='{origin}'/>\
                       <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-me'/>\
                       <encrypted xmlns='urn:monocles:omemo-pq:1'><header sid='99'><keys jid='me@example.org'/></header>\
                       <payload>AAAA</payload></encrypted></message>"
                ),
                Direction::In, Some(sid),
            ).await;
            let row = h.store.message_by_marker(room, origin).await.unwrap().unwrap();
            assert_eq!(row.retracted, retracted, "{origin}");
            assert_eq!(row.stanza_id.as_deref(), Some(sid), "stanza-id backfilled");
        }
    }
}

#[cfg(test)]
mod ephemeral_tests {
    use super::{
        ephemeral_element, ephemeral_stamp, is_timer_change_only, is_unauthenticated_metadata,
        strip_unauthenticated_metadata, timer_setting_change, unix_seconds, NS_CLIENT, NS_EPHEMERAL,
    };
    use minidom::Element;

    fn parse(xml: &str) -> Element {
        xml.parse().unwrap()
    }

    /// PQ OMEMO2: only an explicit change moves the setting.
    #[test]
    fn encrypted_chat_follows_explicit_changes_only() {
        // a timer on its own: the contact changed the setting
        assert_eq!(timer_setting_change(true, false, Some(3600), false), Some(3600));
        // "off", with or without a message
        assert_eq!(timer_setting_change(true, false, None, true), Some(0));
        assert_eq!(timer_setting_change(true, true, None, true), Some(0));
        // a stamp on a message is that message's timer, not a change of our setting
        assert_eq!(timer_setting_change(true, true, Some(3600), false), None);
        // and a message without one says nothing at all
        assert_eq!(timer_setting_change(true, true, None, false), None);
        assert_eq!(timer_setting_change(true, false, None, false), None);
    }

    /// Only an envelope that carries nothing but the timer control is a timer change; a WebXDC
    /// update or a reaction that merely carries the sender's timer is not.
    #[test]
    fn timer_change_only_when_nothing_else_comes_with_it() {
        let ns = NS_EPHEMERAL;
        assert!(is_timer_change_only(&parse(&format!(
            "<content xmlns='urn:xmpp:sce:1'><ephemeral xmlns='{ns}' timer='3600'/></content>"
        ))));
        assert!(is_timer_change_only(&parse(&format!(
            "<content xmlns='urn:xmpp:sce:1'><body xmlns='jabber:client'/><i-want-out xmlns='{ns}'/></content>"
        ))));
        assert!(!is_timer_change_only(&parse(&format!(
            "<content xmlns='urn:xmpp:sce:1'><x xmlns='urn:xmpp:webxdc:0'><data>AAAA</data></x>\
             <thread xmlns='jabber:client'>t</thread><ephemeral xmlns='{ns}' timer='3600'/></content>"
        ))));
        assert!(!is_timer_change_only(&parse(&format!(
            "<content xmlns='urn:xmpp:sce:1'><reactions xmlns='urn:xmpp:reactions:0' id='x'>\
             <reaction>+1</reaction></reactions><ephemeral xmlns='{ns}' timer='3600'/></content>"
        ))));
        assert!(!is_timer_change_only(&parse(&format!(
            "<content xmlns='urn:xmpp:sce:1'><body xmlns='jabber:client'>hi</body>\
             <ephemeral xmlns='{ns}' timer='3600'/></content>"
        ))));
        assert!(!is_timer_change_only(&parse("<content xmlns='urn:xmpp:sce:1'/>")));
    }

    /// Unencrypted chats behave like monocles Android's cleartext path.
    #[test]
    fn cleartext_chat_also_follows_the_stamp() {
        assert_eq!(timer_setting_change(false, true, Some(60), false), Some(60));
        assert_eq!(timer_setting_change(false, false, Some(60), false), Some(60));
        assert_eq!(timer_setting_change(false, true, None, true), Some(0));
        assert_eq!(timer_setting_change(false, true, None, false), None);
    }

    #[test]
    fn stamp_is_read_and_sanity_checked() {
        let with = |timer: &str| {
            parse(&format!(
                "<message xmlns='{NS_CLIENT}'><body>hi</body><ephemeral xmlns='urn:xmpp:ephemeral:0' timer='{timer}'/></message>"
            ))
        };
        assert_eq!(ephemeral_stamp(&with("3600")), Some(3600));
        assert_eq!(ephemeral_stamp(&with("0")), None);
        assert_eq!(ephemeral_stamp(&with("-5")), None);
        assert_eq!(ephemeral_stamp(&with("abc")), None);
        assert_eq!(ephemeral_stamp(&with("99999999999999")), None);
        assert_eq!(ephemeral_stamp(&parse(&format!("<message xmlns='{NS_CLIENT}'><body>hi</body></message>"))), None);
        // what we send is what we read
        let mut msg = parse(&format!("<message xmlns='{NS_CLIENT}'/>"));
        msg.append_child(ephemeral_element(300));
        assert_eq!(ephemeral_stamp(&msg), Some(300));
    }

    /// Strict mode: the unencrypted stanza keeps its message, loses its metadata.
    #[test]
    fn unencrypted_metadata_is_stripped_but_the_message_stays() {
        let msg = parse(&format!(
            "<message xmlns='{NS_CLIENT}' from='bob@example.org/a' type='chat' id='m1'>\
               <body>hello</body>\
               <composing xmlns='http://jabber.org/protocol/chatstates'/>\
               <received xmlns='urn:xmpp:receipts' id='x'/>\
               <received xmlns='urn:xmpp:chat-markers:0' id='x'/>\
               <displayed xmlns='urn:xmpp:chat-markers:0' id='x'/>\
               <reactions xmlns='urn:xmpp:reactions:0' id='x'/>\
               <ephemeral xmlns='urn:xmpp:ephemeral:0' timer='5'/>\
               <i-want-out xmlns='urn:xmpp:ephemeral:0'/>\
               <x xmlns='urn:xmpp:webxdc:0'/>\
               <live-location xmlns='urn:xmpp:live-location:0' id='s' expires='2030-01-01T00:00:00Z'/>\
               <live-location-update xmlns='urn:xmpp:live-location:0' id='s' lat='1' lon='2'/>\
               <request xmlns='urn:xmpp:receipts'/>\
               <markable xmlns='urn:xmpp:chat-markers:0'/>\
               <origin-id xmlns='urn:xmpp:sid:0' id='m1'/>\
             </message>"
        ));
        let stripped = strip_unauthenticated_metadata(msg);
        assert_eq!(stripped.attr("from"), Some("bob@example.org/a"));
        assert_eq!(stripped.attr("id"), Some("m1"));
        let left: Vec<&str> = stripped.children().map(|c| c.name()).collect();
        assert_eq!(left, vec!["body", "request", "markable", "origin-id"]);
        assert!(!stripped.children().any(is_unauthenticated_metadata));
    }

    #[test]
    fn nothing_to_strip_leaves_the_stanza_alone() {
        let msg = parse(&format!("<message xmlns='{NS_CLIENT}' id='m1'><body>hello</body></message>"));
        let stripped = strip_unauthenticated_metadata(msg.clone());
        assert_eq!(String::from(&stripped), String::from(&msg));
    }

    #[test]
    fn timestamps_become_unix_seconds() {
        assert_eq!(unix_seconds("1970-01-01T00:01:40Z"), 100);
        assert_eq!(unix_seconds("1970-01-01T01:01:40.250+01:00"), 100);
        assert!(unix_seconds("not a time") > 1_700_000_000);
    }
}
