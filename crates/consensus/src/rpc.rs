use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::log::LogEntry;
use crate::membership::Membership;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestVoteRequest {
    pub term: u64,
    pub candidate_id: u64,
    pub last_log_index: u64,
    pub last_log_term: u64,
    /// A PreVote (Raft thesis, section 9.6): "would you vote for me at
    /// `term`?". The candidate has not raised its term, and the receiver
    /// changes no state to answer. `false` (the default, also for requests
    /// from nodes that predate PreVote) is an ordinary vote request.
    #[serde(default)]
    pub pre_vote: bool,
    /// Which instance of the sender this is ([`RaftStore::instance`](crate::RaftStore::instance)). `None` from a node that predates it.
    #[serde(default)]
    pub instance: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestVoteResponse {
    pub term: u64,
    pub vote_granted: bool,
    /// Which instance of the sender this is ([`RaftStore::instance`](crate::RaftStore::instance)). `None` from a node that predates it.
    #[serde(default)]
    pub instance: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntriesRequest {
    pub term: u64,
    pub leader_id: u64,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub entries: Vec<LogEntry>,
    pub leader_commit: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendEntriesResponse {
    pub term: u64,
    pub success: bool,
    /// On success, the last entry known to match the leader's log. On a
    /// refusal because the entry before the batch is missing or different,
    /// the follower's last index: where the leader should continue. (`None`
    /// from a node older than phase 57, or when the term was stale.)
    pub match_index: Option<u64>,
    /// Which instance of the sender this is ([`RaftStore::instance`](crate::RaftStore::instance)). `None` from a node that predates it.
    #[serde(default)]
    pub instance: Option<u64>,
}

/// A leader sends this to a follower that has fallen so far behind that the
/// log entries it needs have been compacted away. It carries the whole state
/// machine as of `last_included_index`; `data` is opaque to Raft.
///
/// The snapshot travels in one message. That is simple, and bounded by the
/// caller: it is meant for state that is small enough to send at once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSnapshotRequest {
    pub term: u64,
    pub leader_id: u64,
    /// The snapshot replaces every log entry up to and including this index.
    pub last_included_index: u64,
    /// The term of the entry at `last_included_index`.
    pub last_included_term: u64,
    /// The cluster configuration as of `last_included_index` (`None` from a
    /// leader that predates membership changes).
    #[serde(default)]
    pub membership: Option<Membership>,
    /// The instances recorded in `membership`, which does not carry them
    /// itself (empty from a leader that predates them). Not serialized: this
    /// message travels in a binary encoding without optional fields, which a
    /// node of an earlier version must still read, so the transport has to
    /// carry them beside it.
    #[serde(skip)]
    pub instances: BTreeMap<u64, u64>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallSnapshotResponse {
    pub term: u64,
    /// `false` only when the request came from a stale term.
    pub success: bool,
    /// The leader may treat the follower as holding everything up to here.
    pub match_index: u64,
    /// Which instance of the sender this is ([`RaftStore::instance`](crate::RaftStore::instance)). `None` from a node that predates it.
    #[serde(default)]
    pub instance: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_vote_round_trips_through_json() {
        let req = RequestVoteRequest {
            instance: None,
            term: 3,
            candidate_id: 2,
            last_log_index: 5,
            last_log_term: 2,
            pre_vote: true,
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: RequestVoteRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.term, 3);
        assert_eq!(back.candidate_id, 2);
        assert!(back.pre_vote);
        // A request from a node that predates PreVote is an ordinary vote.
        let old: RequestVoteRequest = serde_json::from_str(
            r#"{"term":3,"candidate_id":2,"last_log_index":5,"last_log_term":2}"#,
        )
        .unwrap();
        assert!(!old.pre_vote);
    }

    #[test]
    fn install_snapshot_round_trips_through_json() {
        let req = InstallSnapshotRequest {
            instances: Default::default(),
            term: 5,
            leader_id: 2,
            last_included_index: 100,
            last_included_term: 4,
            membership: Some(Membership::from_ids([1, 2]).unwrap()),
            data: vec![0, 1, 2, 255],
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: InstallSnapshotRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.last_included_index, 100);
        assert_eq!(back.last_included_term, 4);
        assert_eq!(back.data, vec![0, 1, 2, 255]);
        assert_eq!(back.membership, req.membership);
        let resp = InstallSnapshotResponse {
            instance: None,
            term: 5,
            success: true,
            match_index: 100,
        };
        let back: InstallSnapshotResponse =
            serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
        assert!(back.success && back.match_index == 100);
    }

    #[test]
    fn append_entries_round_trips_through_json() {
        let req = AppendEntriesRequest {
            term: 4,
            leader_id: 1,
            prev_log_index: 2,
            prev_log_term: 3,
            entries: vec![LogEntry {
                term: 4,
                index: 3,
                command: vec![9, 9],
            }],
            leader_commit: 2,
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: AppendEntriesRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.entries[0].command, vec![9, 9]);
    }
}
