//! What earlier mail tells about a new message.
//!
//! Mail sent by users shows whom they write to and which messages can be
//! answered. Mail that comes in shows who has written before, and how that
//! mail was judged. No single message shows any of this, and none of it is in
//! the hands of the sender of a new one.
//!
//! Addresses and message IDs are kept as hashes only. An address counts only
//! if the message proves to come from it: anybody can write any address into a
//! From header.

use std::sync::Arc;

use rusqlite::OptionalExtension;

use crate::config::Scores;
use crate::links::registrable;
use crate::llm::Opinion;
use crate::store::{self, Key, Store};

const DAY: i64 = 24 * 3600;
/// Nothing is known for longer than this.
const KEEP: i64 = 180 * DAY;
/// Mail of a sender is counted per period, and a period is forgotten as a
/// whole, at the latest `KEEP` after it began.
const PERIOD: i64 = 30 * DAY;
/// A greylisted message comes back within a day, a mailing takes a few.
const KEEP_ANSWERS: i64 = 3 * DAY;
/// Mail to more recipients is hardly personal: nothing is taken from it, and
/// nothing known speaks for it.
pub const MAX_RECIPIENTS: usize = 20;
/// The newest of the messages that a message says it answers.
const MAX_REFERENCES: usize = 10;
/// From when on a sender is known to a recipient: after some accepted
/// messages over some days, few of them taken for spam.
const KNOWN_MESSAGES: i64 = 3;
const KNOWN_DAYS: i64 = 7;
const KNOWN_GOOD_PER_BAD: i64 = 5;

pub struct History {
    store: Arc<Store>,
}

/// What is known about an incoming message from earlier ones. All recipients
/// get the same verdict, so each fact holds for every one of them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Past {
    /// It answers a message that the recipient sent.
    pub reply: bool,
    /// The recipient has written to the sender.
    pub correspondent: bool,
    /// Mail the sender has sent to the recipient: with several of them, to
    /// the one who knows the sender least.
    pub earlier: Option<Earlier>,
    /// The address in the From header is proven. Otherwise nothing is known.
    pub proven: bool,
    /// Whether there was anybody to look up. Not for mail to many recipients
    /// or to the sender alone: that nothing was found then means nothing.
    pub looked_up: bool,
    /// Days for which there are records.
    pub days: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Earlier {
    /// Messages delivered without a mark.
    pub good: i64,
    /// Messages marked, refused or discarded.
    pub bad: i64,
    /// Days since the first of them.
    pub days: i64,
}

impl Earlier {
    pub fn known(&self) -> bool {
        self.good >= KNOWN_MESSAGES && self.days >= KNOWN_DAYS && self.good >= self.bad * KNOWN_GOOD_PER_BAD
    }
}

impl Past {
    /// Name and points of what speaks for the message.
    pub fn credits(&self, scores: &Scores) -> Vec<(&'static str, f64)> {
        let all = [
            (self.reply, "history.reply", scores.history.reply),
            (self.correspondent, "history.correspondent", scores.history.correspondent),
            (self.earlier.is_some_and(|earlier| earlier.known()), "history.known_sender", scores.history.known_sender),
        ];
        all.into_iter().filter(|(found, ..)| *found).map(|(_, name, points)| (name, points)).collect()
    }

    /// For the model, in one line. What is missing is only ever called missing:
    /// the records may be new, and users may send mail through other servers.
    pub fn describe(&self) -> String {
        if !self.proven {
            return "the sender's address is not proven, so nothing is known about it".into();
        }
        if !self.looked_up {
            return "earlier mail between this sender and the recipients was not looked up".into();
        }
        let mut facts = Vec::new();
        if self.reply {
            facts.push("this message answers one that the recipient sent".to_owned());
        }
        if self.correspondent {
            facts.push("the recipient has written to this sender".to_owned());
        } else if !self.reply {
            // Mail that only ever went one way is no acquaintance.
            facts.push("no record that the recipient has written to this sender".to_owned());
        }
        facts.push(match self.earlier {
            Some(Earlier { good, bad, days }) => format!(
                "of the earlier messages from this sender to the recipient, {good} were accepted and {bad} taken for \
                 spam, the first {days} days ago"
            ),
            None => "no record of an earlier message from this sender to the recipient".to_owned(),
        });
        if !self.correspondent || self.earlier.is_none() {
            facts.push(format!("records go back {} days", self.days));
        }
        facts.join("; ")
    }
}

fn normal(address: &str) -> String {
    address.trim().to_lowercase()
}

/// The organisation an address belongs to, as far as its name shows.
fn domain(address: &str) -> String {
    let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
    registrable(domain).unwrap_or_else(|| domain.to_owned())
}

impl History {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// `from` is the address in the From header if it is proven. Returns
    /// nothing if the database cannot be used.
    pub async fn look_up(&self, from: Option<&str>, recipients: &[String], references: &[String]) -> Option<Past> {
        let from = from.map(normal);
        // For each recipient: what it has sent to the sender, the sender to
        // it, and its messages to the sender's domain.
        let mut pairs = Vec::new();
        if let Some(from) = from.as_ref().filter(|_| recipients.len() <= MAX_RECIPIENTS) {
            for recipient in recipients.iter().map(|address| normal(address)).filter(|recipient| recipient != from) {
                let ids = references.iter().rev().take(MAX_REFERENCES);
                let answered: Vec<Key> = ids.map(|id| store::key(&[id, &recipient, &domain(from)])).collect();
                pairs.push((store::key(&[&recipient, from]), store::key(&[from, &recipient]), answered));
            }
        }
        let (proven, looked_up) = (from.is_some(), !pairs.is_empty());

        let found = self.store.run(move |db| {
            let now = store::now();
            // Older ones are deleted.
            let days = (now - store::created(db)?).clamp(0, KEEP) / DAY;
            let mut past = Past { proven, looked_up, days, ..Default::default() };

            let mut sent = db.prepare_cached("SELECT 1 FROM sent WHERE key = ?1 AND expires >= ?2")?;
            let mut contact = db.prepare_cached("SELECT 1 FROM contacts WHERE key = ?1 AND expires >= ?2")?;
            let mut sender = db
                .prepare_cached("SELECT min(first), sum(good), sum(bad) FROM senders WHERE key = ?1 AND expires >= ?2")?;
            for (index, (to_sender, from_sender, answered)) in pairs.iter().enumerate() {
                let mut reply = false;
                for key in answered {
                    reply = reply || sent.exists((key, now))?;
                }
                let correspondent = contact.exists((to_sender, now))?;
                let counted: (Option<i64>, Option<i64>, Option<i64>) =
                    sender.query_row((from_sender, now), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
                let earlier = match counted {
                    (Some(first), Some(good), Some(bad)) => Some(Earlier { good, bad, days: (now - first).max(0) / DAY }),
                    _ => None,
                };
                // A sender that one recipient knows must not get to the others
                // with it.
                let first = index == 0;
                past.reply = (first || past.reply) && reply;
                past.correspondent = (first || past.correspondent) && correspondent;
                past.earlier = match (past.earlier, earlier) {
                    _ if first => earlier,
                    (Some(least), Some(earlier)) => {
                        Some(if (earlier.known(), earlier.good) < (least.known(), least.good) { earlier } else { least })
                    }
                    _ => None,
                };
            }
            Ok(past)
        });
        found.await
    }

    /// Counts a message whose fate is decided. `good` means delivered without
    /// a mark.
    pub async fn record_incoming(&self, from: &str, recipients: &[String], good: bool) {
        if recipients.len() > MAX_RECIPIENTS {
            return;
        }
        let from = normal(from);
        let recipients = recipients.iter().map(|address| normal(address));
        let keys: Vec<Key> = recipients.filter(|to| *to != from).map(|to| store::key(&[&from, &to])).collect();
        let work = self.store.run(move |db| {
            let now = store::now();
            let period = now / PERIOD;
            let mut count = db.prepare_cached(
                "INSERT INTO senders (key, period, first, good, bad, expires) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (key, period) DO UPDATE SET good = good + excluded.good, bad = bad + excluded.bad",
            )?;
            for key in &keys {
                count.execute((key, period, now, i64::from(good), i64::from(!good), period * PERIOD + KEEP))?;
            }
            Ok(())
        });
        work.await;
    }

    /// Remembers whom the author of a message wrote to, and the message itself
    /// for the answers to it.
    ///
    /// An answer counts if it goes to the author and comes from a domain the
    /// message went to. The ID alone would not do: that of a message to a
    /// mailing list can be read in the archive of the list.
    pub async fn record_outgoing(&self, author: &str, recipients: &[String], message_id: Option<&str>) {
        let author = normal(author);
        if author.is_empty() || recipients.len() > MAX_RECIPIENTS {
            return;
        }
        let recipients: Vec<String> = recipients.iter().map(|address| normal(address)).collect();
        let mut domains: Vec<String> = recipients.iter().map(|to| domain(to)).collect();
        domains.sort();
        domains.dedup();
        let id = message_id.map(|id| id.trim().trim_matches(['<', '>'])).filter(|id| !id.is_empty());
        let contacts: Vec<Key> =
            recipients.iter().filter(|to| **to != author).map(|to| store::key(&[&author, to])).collect();
        let sent: Vec<Key> =
            id.iter().flat_map(|id| domains.iter().map(|domain| store::key(&[id, author.as_str(), domain]))).collect();
        let work = self.store.run(move |db| {
            let expires = store::now() + KEEP;
            let mut contact = db.prepare_cached(
                "INSERT INTO contacts (key, expires) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET expires = excluded.expires",
            )?;
            for key in &contacts {
                contact.execute((key, expires))?;
            }
            let mut message = db.prepare_cached("INSERT OR REPLACE INTO sent (key, expires) VALUES (?1, ?2)")?;
            for key in &sent {
                message.execute((key, expires))?;
            }
            Ok(())
        });
        work.await;
    }

    /// What the model said when it was asked the same not long ago.
    /// With the category it was sure enough of, if any.
    pub async fn answer(&self, question: Key) -> Option<(Opinion, Option<String>)> {
        let work = self.store.run(move |db| {
            db.prepare_cached(
                "SELECT legitimate, newsletter, spam, phishing, scam, manipulation, category FROM answers
                 WHERE key = ?1 AND expires >= ?2",
            )?
            .query_row((question, store::now()), |row| {
                let opinion = Opinion {
                    legitimate: row.get(0)?,
                    newsletter: row.get(1)?,
                    spam: row.get(2)?,
                    phishing: row.get(3)?,
                    scam: row.get(4)?,
                    manipulation: row.get(5)?,
                };
                Ok((opinion, row.get(6)?))
            })
            .optional()
        });
        work.await.flatten()
    }

    pub async fn keep_answer(&self, question: Key, opinion: Opinion, category: Option<String>) {
        let work = self.store.run(move |db| {
            let Opinion { legitimate, newsletter, spam, phishing, scam, manipulation } = opinion;
            db.prepare_cached(
                "INSERT OR REPLACE INTO answers
                 (key, legitimate, newsletter, spam, phishing, scam, manipulation, category, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?
            .execute((question, legitimate, newsletter, spam, phishing, scam, manipulation, category, store::now() + KEEP_ANSWERS))
        });
        work.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(addresses: &[&str]) -> Vec<String> {
        addresses.iter().map(|address| address.to_string()).collect()
    }

    /// Moves every entry into the past.
    fn age(store: &Store, days: i64) {
        store
            .transact(|db| {
                let seconds = days * DAY;
                db.execute("UPDATE meta SET value = value - ?1", [seconds])?;
                db.execute("UPDATE senders SET first = first - ?1, expires = expires - ?1", [seconds])?;
                db.execute("UPDATE senders SET period = period - ?1", [seconds / PERIOD])?;
                for table in ["contacts", "sent", "answers"] {
                    db.execute(&format!("UPDATE {table} SET expires = expires - ?1"), [seconds])?;
                }
                Ok(())
            })
            .unwrap();
    }

    #[tokio::test]
    async fn people_a_user_wrote_to_are_known() {
        let history = History::new(Store::in_memory());
        let (me, partner) = (list(&["Me@ours.example"]), list(&["joe@partner.example", "ann@partner.example"]));
        history.record_outgoing("Me@ours.example", &partner, Some("<1@ours.example>")).await;

        let past = history.look_up(Some("Joe@Partner.example"), &list(&["me@ours.example"]), &[]).await.unwrap();
        assert!(past.correspondent && !past.reply && past.proven);
        let past = history.look_up(Some("eve@partner.example"), &me, &[]).await.unwrap();
        assert!(!past.correspondent, "another address of the same domain");
        let past = history.look_up(Some("joe@partner.example"), &list(&["you@ours.example"]), &[]).await.unwrap();
        assert!(!past.correspondent, "another recipient");
        let past = history.look_up(None, &me, &[]).await.unwrap();
        assert!(!past.correspondent && !past.proven, "anybody can claim to be Joe");

        age(&history.store, 179);
        assert!(history.look_up(Some("joe@partner.example"), &me, &[]).await.unwrap().correspondent);
        age(&history.store, 2);
        assert!(!history.look_up(Some("joe@partner.example"), &me, &[]).await.unwrap().correspondent, "forgotten");
        history.record_outgoing("me@ours.example", &partner, None).await;
        assert!(history.look_up(Some("joe@partner.example"), &me, &[]).await.unwrap().correspondent);
    }

    #[tokio::test]
    async fn answers_are_recognised_by_the_message_they_answer() {
        let history = History::new(Store::in_memory());
        let me = list(&["me@ours.example"]);
        history.record_outgoing("me@ours.example", &list(&["joe@mail.partner.example", "list@lists.example"]), Some("<1@ours.example>")).await;
        let references = list(&["0@partner.example", "1@ours.example"]);
        let to_me = list(&["me@ours.example"]);

        // From a colleague of Joe.
        let past = history.look_up(Some("ann@partner.example"), &to_me, &references).await.unwrap();
        assert!(past.reply && !past.correspondent);
        let past = history.look_up(Some("ann@partner.example"), &list(&["you@ours.example"]), &references).await.unwrap();
        assert!(!past.reply, "only the author gets answers");
        let past = history.look_up(Some("ann@partner.example"), &me, &list(&["2@ours.example"])).await.unwrap();
        assert!(!past.reply, "another message");

        // The archive of the list shows the ID to everybody.
        let past = history.look_up(Some("eve@evil.example"), &to_me, &references).await.unwrap();
        assert!(!past.reply, "the message did not go there");
        let past = history.look_up(None, &to_me, &references).await.unwrap();
        assert!(!past.reply, "anybody can claim to write from there");
        assert!(history.look_up(Some("owner@lists.example"), &to_me, &references).await.unwrap().reply);

        age(&history.store, 181);
        assert!(!history.look_up(Some("ann@partner.example"), &to_me, &references).await.unwrap().reply, "forgotten");
    }

    #[tokio::test]
    async fn senders_become_known_with_time() {
        let history = History::new(Store::in_memory());
        let (shop, me) = ("news@shop.example", list(&["me@ours.example"]));
        let look_up = || async { history.look_up(Some(shop), &me, &[]).await.unwrap() };
        assert_eq!(look_up().await, Past { proven: true, looked_up: true, ..Default::default() });

        for _ in 0..3 {
            history.record_incoming(shop, &me, true).await;
        }
        let earlier = look_up().await.earlier.unwrap();
        assert_eq!(earlier, Earlier { good: 3, bad: 0, days: 0 });
        assert!(!earlier.known(), "three messages on one day prove little");

        age(&history.store, 40);
        history.record_incoming(shop, &me, true).await;
        let past = look_up().await;
        assert_eq!(past.earlier, Some(Earlier { good: 4, bad: 0, days: 40 }));
        assert_eq!(past.days, 40);
        assert!(past.earlier.unwrap().known());
        assert_eq!(past.credits(&Scores::default()), [("history.known_sender", 1.0)]);
        assert!(history.look_up(Some(shop), &list(&["you@ours.example"]), &[]).await.unwrap().earlier.is_none());

        history.record_incoming(shop, &me, false).await;
        assert!(!look_up().await.earlier.unwrap().known(), "one message in five taken for spam");

        // The first period goes, and what was counted later stays.
        age(&history.store, 145);
        let past = look_up().await;
        assert_eq!((past.earlier.unwrap().good, past.earlier.unwrap().bad), (1, 1));
        age(&history.store, 40);
        let past = look_up().await;
        assert!(past.earlier.is_none(), "nothing is older than six months");
        assert_eq!(past.days, 180, "nor do the records claim to be");
    }

    /// Somebody one user knows writes to that user and to others at once.
    #[tokio::test]
    async fn what_one_recipient_knows_does_not_count_for_the_others() {
        let history = History::new(Store::in_memory());
        let (joe, me, both) = ("joe@partner.example", list(&["me@ours.example"]), list(&["me@ours.example", "you@ours.example"]));
        let references = list(&["1@ours.example"]);
        history.record_outgoing("me@ours.example", &list(&[joe]), Some("1@ours.example")).await;
        for _ in 0..3 {
            history.record_incoming(joe, &me, true).await;
        }
        age(&history.store, 10);
        let all = Scores::default().history;

        let past = history.look_up(Some(joe), &me, &references).await.unwrap();
        assert_eq!(past.credits(&Scores::default()).len(), 3);
        let past = history.look_up(Some(joe), &both, &references).await.unwrap();
        assert_eq!(past, Past { proven: true, looked_up: true, days: 10, ..Default::default() });
        assert!(past.credits(&Scores::default()).is_empty());

        // The other one gets to know Joe too, but less well.
        history.record_outgoing("you@ours.example", &list(&[joe]), Some("1@ours.example")).await;
        history.record_incoming(joe, &list(&["you@ours.example"]), true).await;
        let past = history.look_up(Some(joe), &both, &references).await.unwrap();
        assert!(past.reply && past.correspondent);
        assert_eq!(past.earlier, Some(Earlier { good: 1, bad: 0, days: 0 }));
        assert_eq!(past.credits(&Scores::default()), [("history.reply", all.reply), ("history.correspondent", all.correspondent)]);

        // A copy to oneself changes nothing.
        let past = history.look_up(Some(joe), &list(&["me@ours.example", joe]), &references).await.unwrap();
        assert_eq!(past.credits(&Scores::default()).len(), 3);
        let past = history.look_up(Some(joe), &list(&[joe]), &references).await.unwrap();
        assert!(past.credits(&Scores::default()).is_empty() && !past.looked_up);
    }

    #[tokio::test]
    async fn mail_to_many_recipients_says_nothing() {
        let history = History::new(Store::in_memory());
        let many: Vec<String> = (0..=MAX_RECIPIENTS).map(|number| format!("user{number}@ours.example")).collect();
        let few = &many[..MAX_RECIPIENTS];
        let rows = |table: &str| {
            let count = format!("SELECT count(*) FROM {table}");
            history.store.transact(|db| db.query_row(&count, [], |row| row.get::<_, i64>(0))).unwrap()
        };
        history.record_incoming("a@b.example", &many, true).await;
        history.record_outgoing("a@b.example", &many, Some("1@b.example")).await;
        assert_eq!((rows("senders"), rows("contacts"), rows("sent")), (0, 0, 0));

        history.record_incoming("a@b.example", few, true).await;
        history.record_outgoing("a@b.example", few, Some("1@b.example")).await;
        assert_eq!((rows("senders"), rows("contacts"), rows("sent")), (20, 20, 1));
        for user in few {
            history.record_outgoing(user, &list(&["a@b.example"]), None).await;
        }
        assert!(history.look_up(Some("a@b.example"), few, &[]).await.unwrap().correspondent);
        // They all have written to this sender: the model must not hear otherwise.
        let past = history.look_up(Some("a@b.example"), &many, &[]).await.unwrap();
        assert!(!past.correspondent);
        assert_eq!(past.describe(), "earlier mail between this sender and the recipients was not looked up");
    }

    #[tokio::test]
    async fn answers_of_the_model_are_kept_for_a_while() {
        let history = History::new(Store::in_memory());
        let opinion = Opinion { legitimate: 0.25, spam: 0.75, manipulation: 0.5, ..Default::default() };
        let question = store::key(&["text"]);
        assert_eq!(history.answer(question).await, None);
        history.keep_answer(question, opinion, None).await;
        assert_eq!(history.answer(question).await, Some((opinion, None)));
        history.keep_answer(question, opinion, Some("receipt".into())).await;
        assert_eq!(history.answer(question).await, Some((opinion, Some("receipt".into()))));
        assert_eq!(history.answer(store::key(&["other"])).await, None);
        age(&history.store, 4);
        assert_eq!(history.answer(question).await, None);
    }

    #[test]
    fn the_model_is_told_what_is_known() {
        let line = |past: Past| past.describe();
        assert!(line(Past::default()).contains("not proven"));
        let stranger = Past { proven: true, looked_up: true, days: 12, ..Default::default() };
        assert_eq!(
            line(stranger.clone()),
            "no record that the recipient has written to this sender; no record of an earlier message from this sender \
             to the recipient; records go back 12 days"
        );
        assert!(!line(Past::default()).contains("record"), "nothing is known of an unproven sender");
        // How far the records go back matters for anything that is missing.
        let writes = Past { earlier: Some(Earlier { good: 2, bad: 0, days: 5 }), ..stranger.clone() };
        assert!(line(writes).ends_with("the first 5 days ago; records go back 12 days"));
        assert!(line(Past { correspondent: true, ..stranger }).ends_with("to the recipient; records go back 12 days"));
        let known = Past {
            reply: true,
            correspondent: true,
            earlier: Some(Earlier { good: 9, bad: 1, days: 30 }),
            proven: true,
            looked_up: true,
            days: 90,
        };
        let line = line(known);
        assert!(line.contains("answers one") && line.contains("has written to this sender"), "{line}");
        assert!(!line.contains("record"), "{line}");
        assert!(line.contains("9 were accepted and 1 taken for spam, the first 30 days ago"), "{line}");
        assert!(!line.contains('\n'));
    }
}
