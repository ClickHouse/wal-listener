//! The receiver's state log in object storage. Each record is created once and never
//! overwritten; the current state is the one with the highest generation.
//!
//! - `streaming`: the receiver may be acknowledging WAL; how far is unknown to a reader.
//!   `inherited` is what its writer knew about earlier receivers' acks; absent = unknown.
//! - `fenced`: the receiver stopped acknowledging; every ack any receiver sent is at or
//!   below `frontier_lsn`, and WAL up to `delivered_lsn` is in `dr-tail/`.

use anyhow::{Context, Result};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use walrus::storage::{DynStorage, PutIfAbsentOutcome};

const STATE_DIR: &str = "listener-state";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "lowercase")]
pub(crate) enum State {
    Streaming { inherited: Option<Bound> },
    Fenced(Bound),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bound {
    #[serde(with = "pg_lsn")]
    pub frontier_lsn: u64,
    #[serde(with = "pg_lsn")]
    pub delivered_lsn: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub generation: u64,
    /// Identifies the receiver process that wrote the record.
    pub run: String,
    #[serde(flatten)]
    pub state: State,
}

pub(crate) struct StateLog {
    storage: DynStorage,
}

impl StateLog {
    pub(crate) fn new(storage: DynStorage) -> Self {
        Self { storage }
    }

    /// The record with the highest generation, or `None` when the log is empty.
    pub(crate) async fn latest(&self) -> Result<Option<Record>> {
        let objects: Vec<_> = self
            .storage
            .list(&format!("{STATE_DIR}/"))
            .await
            .context("list the state log")?
            .try_collect()
            .await
            .context("list the state log")?;
        let Some(generation) = objects.iter().filter_map(|o| generation_of(&o.key)).max() else {
            return Ok(None);
        };
        let mut body = Vec::new();
        self.storage
            .get(&key(generation))
            .await
            .context("read the latest state")?
            .read_to_end(&mut body)
            .await
            .context("read the latest state")?;
        let record: Record = serde_json::from_slice(&body).context("parse the latest state")?;
        Ok(Some(record))
    }

    /// Create `record` at its generation. `false` when that generation is already taken.
    pub(crate) async fn create(&self, record: &Record) -> Result<bool> {
        let body = serde_json::to_vec(record)?;
        let size = body.len() as u64;
        let outcome = self
            .storage
            .put_if_absent(
                &key(record.generation),
                Box::pin(std::io::Cursor::new(body)),
                Some(size),
            )
            .await
            .context("create a state record")?;
        Ok(outcome == PutIfAbsentOutcome::Created)
    }
}

fn key(generation: u64) -> String {
    format!("{STATE_DIR}/{generation:020}.json")
}

fn generation_of(key: &str) -> Option<u64> {
    let name = key.rsplit('/').next()?;
    name.strip_suffix(".json")?.parse().ok()
}

mod pg_lsn {
    use serde::{Deserialize, Deserializer, Serializer};
    use walrus::pg::backup::{format_pg_lsn, parse_pg_lsn};

    pub(super) fn serialize<S: Serializer>(lsn: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_pg_lsn(*lsn))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        parse_pg_lsn(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use walrus::pg::backup::{format_pg_lsn, parse_pg_lsn};

    fn log(dir: &std::path::Path) -> StateLog {
        StateLog::new(Arc::new(
            crate::listener::test_support::CreateIfAbsentFs::new(dir.to_path_buf()),
        ))
    }

    fn fenced(generation: u64, frontier_lsn: u64, delivered_lsn: u64) -> Record {
        Record {
            generation,
            run: "r1".into(),
            state: State::Fenced(Bound {
                frontier_lsn,
                delivered_lsn,
            }),
        }
    }

    #[tokio::test]
    async fn an_empty_log_has_no_state() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(log(dir.path()).latest().await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_highest_generation_is_the_current_state() {
        let dir = tempfile::tempdir().unwrap();
        let l = log(dir.path());
        let streaming = Record {
            generation: 1,
            run: "r1".into(),
            state: State::Streaming { inherited: None },
        };
        assert!(l.create(&streaming).await.unwrap());
        assert!(l.create(&fenced(2, 0x5000, 0x4000)).await.unwrap());
        assert_eq!(l.latest().await.unwrap(), Some(fenced(2, 0x5000, 0x4000)));
    }

    #[tokio::test]
    async fn a_generation_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let l = log(dir.path());
        assert!(l.create(&fenced(3, 0x10, 0x10)).await.unwrap());
        assert!(
            !l.create(&fenced(3, 0x20, 0x20)).await.unwrap(),
            "the generation is taken"
        );
        assert_eq!(l.latest().await.unwrap(), Some(fenced(3, 0x10, 0x10)));
    }

    #[test]
    fn a_fenced_record_stores_lsns_as_postgres_text() {
        let json = serde_json::to_value(fenced(7, 0x16B3750, 0x1000000)).unwrap();
        assert_eq!(json["state"], "fenced");
        assert_eq!(json["frontier_lsn"], format_pg_lsn(0x16B3750).to_string());
        assert_eq!(json["delivered_lsn"], "0/1000000");
        assert_eq!(parse_pg_lsn("0/16B3750").unwrap(), 0x16B3750);
    }

    #[test]
    fn a_streaming_record_round_trips_its_inherited_bound() {
        let known = Some(Bound {
            frontier_lsn: 0x50,
            delivered_lsn: 0x40,
        });
        for inherited in [None, known] {
            let r = Record {
                generation: 2,
                run: "r2".into(),
                state: State::Streaming { inherited },
            };
            let back: Record = serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
            assert_eq!(back, r);
        }
    }
}
