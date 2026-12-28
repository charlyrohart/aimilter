//! Antispam milter for Postfix and Sendmail using local decision models.

pub mod account;
pub mod attachments;
pub mod auth;
pub mod blocklist;
pub mod calibrate;
pub mod config;
pub mod content;
pub mod engine;
pub mod greylist;
pub mod history;
pub mod html;
pub mod links;
pub mod llm;
pub mod logging;
pub mod pictures;
pub mod proto;
pub mod server;
pub mod session;
pub mod store;
