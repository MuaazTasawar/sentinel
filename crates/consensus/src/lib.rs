pub mod actor;
pub mod log;
pub mod membership;
pub mod persist;
pub mod rpc;
pub mod state;

pub use actor::{
    ApplyItem, ElectionTimeoutRange, MembershipStatus, RaftHandle, SnapshotStatus, Transport,
    TransportError, spawn_raft_actor, spawn_raft_actor_joining, spawn_raft_actor_persistent,
    spawn_raft_actor_with_apply,
};
pub use log::{LogEntry, LogError, LogOp, ReplicatedLog};
pub use membership::{CONFIG_MAGIC, MAX_VOTERS, Member, Membership, MembershipError};
pub use persist::{
    FileStore, MAX_SNAPSHOT_BYTES, MemoryStore, PersistError, PersistedState, RaftStore,
};
pub use rpc::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    RequestVoteRequest, RequestVoteResponse,
};
pub use state::{
    MAX_BYTES_PER_APPEND, MAX_ENTRIES_PER_APPEND, RaftState, ReplicationOutcome, Role,
    SnapshotDecision, SnapshotError,
};

#[derive(thiserror::Error, Debug)]
pub enum ConsensusError {
    #[error("not the leader")]
    NotLeader,
    #[error("term mismatch: local {local}, remote {remote}")]
    TermMismatch { local: u64, remote: u64 },
    /// The proposal was appended but not confirmed committed in time. It
    /// may still commit later; callers must treat the outcome as unknown.
    #[error("timed out waiting for the entry to be committed by a majority")]
    CommitTimeout,
    /// The entry this node proposed was overwritten by a different leader's
    /// entry at the same index, so it will never commit.
    #[error("leadership was lost before the entry committed; it was discarded")]
    LeadershipLost,
    #[error("empty commands are reserved for leader no-ops")]
    EmptyCommand,
    /// A snapshot was refused (too large, or not yet applied); nothing changed.
    #[error("snapshot refused: {0}")]
    SnapshotRefused(String),
    #[error("the raft actor has stopped")]
    Stopped,
    /// A read index was asked for, but a majority did not confirm this
    /// node's leadership in time (it may have lost its majority).
    #[error("timed out confirming leadership with a majority for a read")]
    ReadTimeout,
    /// Commands starting with [`CONFIG_MAGIC`] are reserved for membership
    /// changes.
    #[error("commands starting with the membership marker are reserved")]
    ReservedCommand,
    /// A membership change is already under way, or this leader has not yet
    /// committed an entry of its own term. Retry shortly.
    #[error("a membership change is already in progress; retry once it completes")]
    MembershipChangeInProgress,
    #[error("invalid membership: {0}")]
    InvalidMembership(String),
}
