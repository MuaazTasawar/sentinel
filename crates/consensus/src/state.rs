use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::ConsensusError;
use crate::log::{LogEntry, LogError, ReplicatedLog};
use crate::membership::{Member, Membership, is_config_command};
use crate::persist::PersistedState;
use crate::rpc::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    RequestVoteRequest, RequestVoteResponse,
};

/// Upper bound on entries carried by one AppendEntries message, so a
/// far-behind follower is caught up in bounded chunks rather than one
/// enormous request.
pub const MAX_ENTRIES_PER_APPEND: usize = 64;
/// Most command bytes in one AppendEntries message, unless a single entry is
/// larger (it then travels alone). `HttpTransport` sends JSON, where a byte
/// takes up to four characters, so a full batch stays under 2 MiB: the most
/// that nodes from before phase 57 accept.
pub const MAX_BYTES_PER_APPEND: usize = 448 * 1024;

/// Why a local snapshot could not be taken.
#[derive(thiserror::Error, Debug)]
pub enum SnapshotError {
    #[error("cannot snapshot to index {upto}: only entries up to {last_applied} have been applied")]
    NotApplied { upto: u64, last_applied: u64 },
    #[error(transparent)]
    Log(#[from] LogError),
}

/// What to do about a snapshot a leader sent us.
#[derive(Debug, Clone)]
pub struct SnapshotDecision {
    pub response: InstallSnapshotResponse,
    /// `true`: the snapshot moved this node forward, and the caller must (in
    /// this order) make it durable, replace the state machine with its data,
    /// and only then send `response`. `false`: nothing changes, either
    /// because the request was stale or because this node had already
    /// applied at least that far.
    pub install: bool,
}

/// What the actor should do after the leader processed a follower's reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplicationOutcome {
    /// Send this follower another AppendEntries right away (it either
    /// rejected the last one, so we backed up, or it is still behind).
    pub retry_now: bool,
    /// `commit_index` moved forward as a result of this reply.
    pub commit_advanced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

/// The deterministic core of Raft: given an RPC (or a locally-triggered
/// election), what should this node's state become, and what should it
/// reply? Nothing here touches the network, a clock, or storage -
/// Phase 6's Tokio actor owns timers and message passing and calls into
/// this type, which makes the actual consensus logic testable without
/// spinning up any async runtime or simulating real time.
#[derive(Debug)]
pub struct RaftState {
    pub node_id: u64,
    pub current_term: u64,
    pub voted_for: Option<u64>,
    pub role: Role,
    pub log: ReplicatedLog,
    pub commit_index: u64,
    pub last_applied: u64,
    votes_received: HashSet<u64>,
    /// Leader-only: the next log index to send to each peer.
    next_index: HashMap<u64, u64>,
    /// Leader-only: the highest index known to be replicated on each peer.
    match_index: HashMap<u64, u64>,
    /// Leader-only: which tracking of each peer `next_index` and
    /// `match_index` belong to. A node that is removed, wiped and added back
    /// under its id is tracked anew, with a new number, so a late answer from
    /// the node it replaced is not taken for its own.
    tracking: HashMap<u64, u64>,
    /// The last number given out in `tracking`. Never reused.
    last_tracking: u64,
    /// This node's instance (see [`crate::RaftStore::instance`]).
    instance: Option<u64>,
    /// Leader-only: the instance each peer answered as, until the
    /// configuration records one for it.
    seen: HashMap<u64, u64>,
    /// Leader-only: voters that now answer as another instance than the one
    /// that counts. They are sent the log but are part of no majority.
    replaced: BTreeSet<u64>,
    /// The configuration in force: the latest configuration entry in the log,
    /// committed or not, or `base_membership` if the log holds none.
    membership: Membership,
    /// Index and term of the entry `membership` came from; `(0, 0)` when it
    /// is `base_membership`.
    membership_at: (u64, u64),
    /// The configuration as of the snapshot, or the one the node was started
    /// with if it has never had a snapshot.
    base_membership: Membership,
    /// Whether `base_membership` came from a snapshot (and so must not be
    /// replaced by the configuration the node is started with).
    base_from_snapshot: bool,
    /// Leader-only: nodes the latest change removed that have not yet
    /// received the entry that removed them. The leader keeps replicating to
    /// them until they have, so that they learn they are out and stop
    /// standing for election.
    retiring: BTreeSet<u64>,
    /// Leader-only: nodes that are not in the configuration but get the log
    /// anyway, so that a node about to be added is caught up before it
    /// votes (Raft paper, section 6). Not replicated: a new leader starts
    /// with none.
    learners: BTreeSet<u64>,
    /// A PreVote round in progress: the term it asks about (always
    /// `current_term + 1` while it is valid) and who said yes, this node
    /// included. Not persisted; any change of term or contact with a leader
    /// ends it.
    pre_votes: Option<(u64, HashSet<u64>)>,
    /// The leader of `current_term`, as far as this node knows: itself once
    /// elected, or the sender of a valid AppendEntries or InstallSnapshot.
    /// `None` after a change of term until it hears from the new leader.
    /// Not persisted. Used to point clients (and forwarded requests) at the
    /// leader.
    leader_id: Option<u64>,
}

impl RaftState {
    pub fn new(node_id: u64) -> Self {
        Self {
            node_id,
            current_term: 0,
            voted_for: None,
            role: Role::Follower,
            log: ReplicatedLog::new(),
            commit_index: 0,
            last_applied: 0,
            votes_received: HashSet::new(),
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            tracking: HashMap::new(),
            last_tracking: 0,
            instance: None,
            seen: HashMap::new(),
            replaced: BTreeSet::new(),
            membership: Self::solo(node_id),
            membership_at: (0, 0),
            base_membership: Self::solo(node_id),
            base_from_snapshot: false,
            retiring: BTreeSet::new(),
            learners: BTreeSet::new(),
            pre_votes: None,
            leader_id: None,
        }
    }

    /// The leader of the current term, if this node knows it.
    pub fn leader_id(&self) -> Option<u64> {
        self.leader_id
    }

    /// A one-node configuration. Not checked (node id 0 is allowed in tests).
    fn solo(node_id: u64) -> Membership {
        Membership {
            voters: vec![Member::new(node_id, "")],
            joint_old: None,
            instances: Default::default(),
        }
    }

    /// Rebuilds a node from what it persisted before a restart. It comes back
    /// as a follower with nothing known to be committed; the leader's next
    /// heartbeat tells it the commit index.
    pub fn restore(node_id: u64, persisted: PersistedState) -> Result<Self, LogError> {
        let mut state = Self::new(node_id);
        state.current_term = persisted.term;
        state.voted_for = persisted.voted_for;
        state.log = ReplicatedLog::reconcile_with_snapshot(
            persisted.snapshot_index,
            persisted.snapshot_term,
            persisted.entries,
        )?;
        // The snapshot covers committed entries, and the state machine is
        // restored to it, so everything up to there counts as applied.
        state.commit_index = state.log.snapshot_index();
        state.last_applied = state.log.snapshot_index();
        if let Some(m) = persisted.snapshot_membership {
            state.base_membership = m;
            state.base_from_snapshot = true;
        }
        state.refresh_membership();
        Ok(state)
    }

    // -----------------------------------------------------------------
    // Membership
    // -----------------------------------------------------------------

    /// The configuration in force (see [`crate::membership`]).
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// Index of the log entry the configuration in force came from (0 if it
    /// comes from the snapshot or from how the node was started).
    pub fn membership_index(&self) -> u64 {
        self.membership_at.0
    }

    /// The configuration as of this node's snapshot: what a snapshot taken
    /// or sent now must carry.
    pub fn snapshot_membership(&self) -> &Membership {
        &self.base_membership
    }

    /// Sets the configuration a node starts from when neither its snapshot
    /// nor its log says otherwise: the fixed peer list of a cluster that has
    /// never changed its membership. Ignored if a snapshot carried one.
    pub fn set_bootstrap_membership(&mut self, membership: Membership) {
        if !self.base_from_snapshot {
            self.base_membership = membership;
            self.refresh_membership();
        }
    }

    /// Whether this node may stand for election: only voters may. A node
    /// that was removed, or that is joining and has not yet received the
    /// configuration that adds it, waits.
    pub fn can_campaign(&self) -> bool {
        self.membership.is_voter(self.node_id) && !self.lost_its_storage()
    }

    /// Sets which instance this node is. Call it before the node runs.
    pub fn set_instance(&mut self, instance: Option<u64>) {
        self.instance = instance;
    }

    /// This node's instance, if it has one.
    pub fn instance(&self) -> Option<u64> {
        self.instance
    }

    /// Whether the configuration records another instance under this node's
    /// id: it once held a vote here and has forgotten what it did with it.
    pub fn lost_its_storage(&self) -> bool {
        !self.membership.admits(self.node_id, self.instance)
    }

    /// Voters this node knows do not count, because they lost their storage:
    /// on the leader those that answered it as another instance, elsewhere
    /// only this node itself.
    pub fn replaced(&self) -> Vec<u64> {
        let mut ids = self.replaced.clone();
        if self.lost_its_storage() {
            ids.insert(self.node_id);
        }
        ids.into_iter().collect()
    }

    /// Leader-only: whether what `peer` last answered counts toward a
    /// majority.
    pub fn counts(&self, peer: u64) -> bool {
        !self.replaced.contains(&peer)
    }

    /// Leader-only: notes which instance of `peer` just answered.
    fn note_instance(&mut self, peer: u64, instance: Option<u64>) {
        let admitted = if self.membership.instances.contains_key(&peer) {
            self.membership.admits(peer, instance)
        } else {
            match (self.seen.get(&peer), instance) {
                (Some(&first), Some(now)) => first == now,
                _ => true,
            }
        };
        let changed = if admitted {
            if let Some(i) = instance {
                self.seen.insert(peer, i);
            }
            self.replaced.remove(&peer)
        } else if self.membership.is_voter(peer) {
            let new = self.replaced.insert(peer);
            if new {
                tracing::error!(
                    peer,
                    "this node has lost its storage, or runs on another: it does not count toward a majority. Remove it from the cluster and add it back"
                );
            }
            new
        } else {
            // Not a voter yet: it owes the cluster nothing, start over.
            self.seen.extend(instance.map(|i| (peer, i)));
            true
        };
        if changed && let Some(matched) = self.match_index.get_mut(&peer) {
            *matched = 0;
        }
    }

    /// Leader-only: once the configuration in force has committed, records
    /// the instance of every voter that has answered and has none recorded.
    /// The voters stay the same, so this needs no joint configuration.
    /// Returns whether it appended an entry.
    fn record_instances(&mut self) -> bool {
        if self.role != Role::Leader
            || self.membership.is_joint()
            || self.membership_at.0 > self.commit_index
            || self.log.term_at(self.commit_index) != self.current_term
        {
            return false;
        }
        let mut next = self.membership.clone();
        for m in &self.membership.voters {
            let instance = if m.id == self.node_id {
                self.instance
            } else if self.counts(m.id) {
                self.seen.get(&m.id).copied()
            } else {
                None
            };
            if let Some(i) = instance {
                next.instances.entry(m.id).or_insert(i);
            }
        }
        if next.instances == self.membership.instances {
            return false;
        }
        self.log.append_new(self.current_term, next.encode());
        self.refresh_membership();
        true
    }

    /// Whether to ignore a vote request from `candidate` altogether (no vote,
    /// and no adopting its term): it is not a voter in this node's
    /// configuration. This is how a removed node that never learned of its
    /// removal is kept from disrupting the cluster with ever higher terms.
    /// Ignoring a request never endangers safety; a candidate that can win
    /// is always a voter of the configurations its voters hold. The same goes
    /// for one that is another instance than the configuration records, and a
    /// node that has lost its storage gives no votes at all.
    pub fn ignores_candidate(&self, candidate: u64, instance: Option<u64>) -> bool {
        !self.membership.is_voter(candidate)
            || !self.membership.admits(candidate, instance)
            || self.lost_its_storage()
    }

    /// The other nodes this one talks to: every voter of the configuration
    /// in force and, on a leader, nodes that are being told they were removed.
    pub fn peers(&self) -> Vec<u64> {
        let mut ids = self.membership.all_ids();
        if self.role == Role::Leader {
            ids.extend(self.retiring.iter().copied());
            ids.extend(self.learners.iter().copied());
        }
        ids.remove(&self.node_id);
        ids.into_iter().collect()
    }

    /// Recomputes the configuration in force from the log, from scratch.
    fn refresh_membership(&mut self) {
        let floor = self.log.snapshot_index();
        let mut i = self.log.last_index();
        while i > floor {
            if let Some(entry) = self.log.get(i)
                && is_config_command(&entry.command)
            {
                match Membership::decode(&entry.command) {
                    Ok(m) => {
                        let at = (i, entry.term);
                        self.set_membership(m, at);
                        return;
                    }
                    Err(e) => {
                        tracing::error!(index = i, error = %e, "ignoring a damaged configuration entry");
                    }
                }
            }
            i -= 1;
        }
        self.set_membership(self.base_membership.clone(), (0, 0));
    }

    /// Call after the log changed: recomputes the configuration if `appended`
    /// holds a configuration entry or the entry it came from was overwritten.
    fn after_log_change(&mut self, appended: &[LogEntry]) {
        let (index, term) = self.membership_at;
        let lost = index > 0 && (index > self.log.last_index() || self.log.term_at(index) != term);
        if lost || appended.iter().any(|e| is_config_command(&e.command)) {
            self.refresh_membership();
        }
    }

    fn set_membership(&mut self, membership: Membership, at: (u64, u64)) {
        if self.role == Role::Leader {
            let before = self.membership.all_ids();
            let after = membership.all_ids();
            self.retiring.extend(before.difference(&after).copied());
            let me = self.node_id;
            self.retiring.retain(|id| !after.contains(id) && *id != me);
            // Added without having been a learner first: whatever is known
            // of an earlier node with this id says nothing about this one.
            for id in after.difference(&before) {
                if !self.learners.contains(id) {
                    self.forget_progress(*id);
                }
            }
            self.learners.retain(|id| !after.contains(id));
        } else {
            self.retiring.clear();
            self.learners.clear();
        }
        self.membership = membership;
        self.membership_at = at;
        if self.role == Role::Leader {
            self.sync_progress();
        }
    }

    /// Leader-only: tracks replication for exactly the current peers. A peer
    /// that is new starts at the end of the log and backs up from there.
    fn sync_progress(&mut self) {
        let peers = self.peers();
        let next = self.log.last_index() + 1;
        for &p in &peers {
            self.next_index.entry(p).or_insert(next);
            self.match_index.entry(p).or_insert(0);
            if let Entry::Vacant(e) = self.tracking.entry(p) {
                self.last_tracking += 1;
                e.insert(self.last_tracking);
            }
        }
        self.next_index.retain(|p, _| peers.contains(p));
        self.match_index.retain(|p, _| peers.contains(p));
        self.tracking.retain(|p, _| peers.contains(p));
        self.seen.retain(|p, _| peers.contains(p));
        self.replaced.retain(|p| peers.contains(p));
    }

    /// Leader-only: drops what is known of `peer`'s log. Answers to requests
    /// sent to it so far no longer count.
    fn forget_progress(&mut self, peer: u64) {
        self.next_index.remove(&peer);
        self.match_index.remove(&peer);
        self.tracking.remove(&peer);
        self.seen.remove(&peer);
        self.replaced.remove(&peer);
    }

    /// Leader-only: the number of the current tracking of `peer` (0 if it is
    /// not tracked). Take it when a request is sent and pass it back with the
    /// answer.
    pub fn tracking_of(&self, peer: u64) -> u64 {
        self.tracking.get(&peer).copied().unwrap_or(0)
    }

    /// Leader-only: forgets removed nodes that now hold the entry that
    /// removed them.
    fn prune_retiring(&mut self) {
        if self.retiring.is_empty() || self.membership.is_joint() {
            return;
        }
        let removed_at = self.membership_at.0;
        let done: Vec<u64> = self
            .retiring
            .iter()
            .copied()
            .filter(|p| self.match_index.get(p).is_some_and(|&m| m >= removed_at))
            .collect();
        if !done.is_empty() {
            for p in &done {
                self.retiring.remove(p);
            }
            self.sync_progress();
        }
    }

    /// Leader-only: starts replicating the log to `node`, which is not a
    /// voter, so it can catch up before a membership change adds it. Its
    /// progress is then visible through
    /// [`replication_progress`](Self::replication_progress). A node that
    /// already votes needs nothing and is accepted as is.
    pub fn add_learner(&mut self, node: u64) -> Result<(), ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader);
        }
        if node == 0 || node == self.node_id {
            return Err(ConsensusError::InvalidMembership(format!(
                "node {node} cannot be added as a learner"
            )));
        }
        if !self.membership.is_voter(node) && self.learners.insert(node) {
            // A node removed earlier may still be tracked here, if it never
            // confirmed its removal (its disk was lost, say). The one that
            // comes back under its id may hold nothing: start from scratch.
            self.retiring.remove(&node);
            self.forget_progress(node);
            self.sync_progress();
        }
        Ok(())
    }

    /// Leader-only: stops replicating to a learner (nothing happens for a
    /// node that is not one).
    pub fn remove_learner(&mut self, node: u64) {
        if self.learners.remove(&node) {
            self.sync_progress();
        }
    }

    /// Leader-only: starts moving the cluster to `voters` by appending the
    /// joint configuration. Returns its index. The leader appends the final
    /// configuration by itself once the joint one commits.
    ///
    /// Refused while a change is under way (or the last one has not
    /// committed), and before this leader has committed an entry of its own
    /// term, which guarantees it knows the latest committed configuration.
    /// Asking for the configuration already in force changes nothing and
    /// returns the index of the entry it came from.
    pub fn propose_membership(&mut self, voters: Vec<Member>) -> Result<u64, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader);
        }
        if self.membership.is_joint()
            || self.membership_at.0 > self.commit_index
            || self.log.term_at(self.commit_index) != self.current_term
        {
            return Err(ConsensusError::MembershipChangeInProgress);
        }
        let mut joint = self
            .membership
            .joint_to(voters)
            .map_err(|e| ConsensusError::InvalidMembership(e.to_string()))?;
        if joint.voters == self.membership.voters {
            return Ok(self.membership_at.0);
        }
        for m in &joint.voters {
            // Only a learner's instance is known to be that of the node being
            // added; without one it is recorded once it has answered.
            if !self.membership.is_voter(m.id)
                && self.learners.contains(&m.id)
                && let Some(&i) = self.seen.get(&m.id)
            {
                joint.instances.insert(m.id, i);
            }
        }
        let index = self.log.append_new(self.current_term, joint.encode());
        self.refresh_membership();
        self.advance_commit_index();
        Ok(index)
    }

    /// Leader-only, after the commit index moved: takes the next step of a
    /// membership change. Returns whether it appended an entry.
    fn after_commit(&mut self) -> bool {
        if self.role != Role::Leader || self.commit_index < self.membership_at.0 {
            return false;
        }
        if self.membership.is_joint() {
            // C_old,new is committed: now C_new on its own.
            let settled = self.membership.settled();
            self.log.append_new(self.current_term, settled.encode());
            self.refresh_membership();
            return true;
        }
        if !self.membership.is_voter(self.node_id) {
            // C_new is committed and does not include this node.
            tracing::info!(
                term = self.current_term,
                "removed from the cluster: stepping down"
            );
            self.role = Role::Follower;
            self.retiring.clear();
            self.learners.clear();
        }
        self.record_instances()
    }

    fn step_down_if_stale(&mut self, term: u64) {
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
            self.role = Role::Follower;
            self.votes_received.clear();
            self.pre_votes = None;
            self.leader_id = None;
        }
    }

    /// Starts a PreVote round instead of an election: asks the voters whether
    /// they would vote for this node at `current_term + 1`, without raising
    /// its own term or voting. Only once a quorum says yes
    /// ([`record_pre_vote`](Self::record_pre_vote)) does the node call
    /// [`become_candidate`](Self::become_candidate). A node that cannot win
    /// (cut off, or with a stale log) therefore never raises its term, and
    /// cannot depose a working leader when it reconnects.
    pub fn start_pre_vote(&mut self) -> RequestVoteRequest {
        let term = self.current_term + 1;
        self.pre_votes = Some((term, HashSet::from([self.node_id])));
        RequestVoteRequest {
            term,
            candidate_id: self.node_id,
            last_log_index: self.log.last_index(),
            last_log_term: self.log.last_term(),
            instance: self.instance,
            pre_vote: true,
        }
    }

    /// Answers a PreVote **without changing any state**: yes only if the
    /// candidate asks about a term above this node's, its log is at least
    /// as up to date, and this node has no live leader (`leader_alive`: the
    /// caller heard from a leader of the current term within the minimum
    /// election timeout; a leader always counts itself as live).
    pub fn handle_pre_vote(
        &self,
        req: &RequestVoteRequest,
        leader_alive: bool,
    ) -> RequestVoteResponse {
        let granted = req.term > self.current_term
            && !leader_alive
            && self.role != Role::Leader
            && self.is_log_up_to_date(req.last_log_term, req.last_log_index);
        RequestVoteResponse {
            instance: self.instance,
            term: self.current_term,
            vote_granted: granted,
        }
    }

    /// Counts a PreVote answer. Returns whether a quorum of the configuration
    /// in force (both halves of a joint one) would vote for this node, which
    /// is the signal to start a real election. An answer with a higher term
    /// is adopted like any other; answers to a round that has since ended
    /// are ignored.
    pub fn record_pre_vote(&mut self, resp: RequestVoteResponse, voter_id: u64) -> bool {
        self.step_down_if_stale(resp.term);
        if !self.membership.admits(voter_id, resp.instance) {
            tracing::warn!(
                voter = voter_id,
                "ignoring the vote of a node that has lost its storage"
            );
            return false;
        }
        let term = self.current_term;
        match &mut self.pre_votes {
            Some((round, yes)) if *round == term + 1 && self.role != Role::Leader => {
                if resp.vote_granted {
                    yes.insert(voter_id);
                }
            }
            _ => return false,
        }
        self.pre_vote_won()
    }

    /// Whether the PreVote round in progress has a quorum (true at once when
    /// this node is the only voter).
    pub fn pre_vote_won(&self) -> bool {
        match &self.pre_votes {
            Some((round, yes)) if *round == self.current_term + 1 && self.role != Role::Leader => {
                self.membership.has_quorum(|id| yes.contains(&id))
            }
            _ => false,
        }
    }

    pub fn is_log_up_to_date(&self, candidate_last_term: u64, candidate_last_index: u64) -> bool {
        let (my_term, my_index) = (self.log.last_term(), self.log.last_index());
        candidate_last_term > my_term
            || (candidate_last_term == my_term && candidate_last_index >= my_index)
    }

    /// Answers a vote request. A PreVote is never treated as a vote: it is
    /// answered by [`handle_pre_vote`](Self::handle_pre_vote), changing
    /// nothing, with only a leader counting as having a live leader (callers
    /// that know when they last heard from one call `handle_pre_vote`).
    pub fn handle_request_vote(&mut self, req: RequestVoteRequest) -> RequestVoteResponse {
        if req.pre_vote {
            return self.handle_pre_vote(&req, self.role == Role::Leader);
        }
        self.step_down_if_stale(req.term);

        if req.term < self.current_term {
            return RequestVoteResponse {
                instance: self.instance,
                term: self.current_term,
                vote_granted: false,
            };
        }

        let can_vote = match self.voted_for {
            None => true,
            Some(already_voted_for) => already_voted_for == req.candidate_id,
        };
        let log_ok = self.is_log_up_to_date(req.last_log_term, req.last_log_index);

        if can_vote && log_ok {
            self.voted_for = Some(req.candidate_id);
            RequestVoteResponse {
                instance: self.instance,
                term: self.current_term,
                vote_granted: true,
            }
        } else {
            RequestVoteResponse {
                instance: self.instance,
                term: self.current_term,
                vote_granted: false,
            }
        }
    }

    pub fn handle_append_entries(&mut self, req: AppendEntriesRequest) -> AppendEntriesResponse {
        self.step_down_if_stale(req.term);

        if req.term < self.current_term {
            return AppendEntriesResponse {
                instance: self.instance,
                term: self.current_term,
                success: false,
                match_index: None,
            };
        }

        self.role = Role::Follower;
        // A live leader: no reason to campaign.
        self.pre_votes = None;
        self.leader_id = Some(req.leader_id);

        match self
            .log
            .append_entries(req.prev_log_index, req.prev_log_term, &req.entries)
        {
            Ok(()) => {
                self.after_log_change(&req.entries);
                let new_last_index = req.prev_log_index + req.entries.len() as u64;
                if req.leader_commit > self.commit_index {
                    self.commit_index = req.leader_commit.min(new_last_index);
                }
                AppendEntriesResponse {
                    instance: self.instance,
                    term: self.current_term,
                    success: true,
                    match_index: Some(new_last_index),
                }
            }
            Err(_) => AppendEntriesResponse {
                instance: self.instance,
                term: self.current_term,
                success: false,
                match_index: Some(self.log.last_index()),
            },
        }
    }

    pub fn become_candidate(&mut self) -> RequestVoteRequest {
        self.current_term += 1;
        self.role = Role::Candidate;
        self.voted_for = Some(self.node_id);
        self.votes_received.clear();
        self.votes_received.insert(self.node_id);
        self.retiring.clear();
        self.learners.clear();
        self.pre_votes = None;
        self.leader_id = None;

        RequestVoteRequest {
            term: self.current_term,
            candidate_id: self.node_id,
            last_log_index: self.log.last_index(),
            last_log_term: self.log.last_term(),
            instance: self.instance,
            pre_vote: false,
        }
    }

    /// Counts a vote. Returns whether this candidate now has a quorum of
    /// the configuration in force (both halves of a joint one).
    pub fn record_vote(&mut self, resp: RequestVoteResponse, voter_id: u64) -> bool {
        self.step_down_if_stale(resp.term);
        if !self.membership.admits(voter_id, resp.instance) {
            tracing::warn!(
                voter = voter_id,
                "ignoring the vote of a node that has lost its storage"
            );
            return false;
        }
        if self.role != Role::Candidate || resp.term != self.current_term {
            return false;
        }
        if resp.vote_granted {
            self.votes_received.insert(voter_id);
        }
        self.election_won()
    }

    /// Whether this candidate already has the votes it needs (true straight
    /// after [`become_candidate`](Self::become_candidate) when it is the
    /// only voter).
    pub fn election_won(&self) -> bool {
        self.role == Role::Candidate
            && self
                .membership
                .has_quorum(|id| self.votes_received.contains(&id))
    }

    pub fn become_leader(&mut self) {
        debug_assert_eq!(
            self.role,
            Role::Candidate,
            "only a candidate can become leader"
        );
        self.role = Role::Leader;
        self.leader_id = Some(self.node_id);
    }

    /// Called by the actor right after winning an election (after
    /// `become_leader`). Resets per-peer replication progress and appends a
    /// no-op entry for the new term, which is what lets entries inherited
    /// from earlier terms become committed.
    pub fn on_elected(&mut self) {
        debug_assert_eq!(self.role, Role::Leader);
        self.retiring.clear();
        self.learners.clear();
        self.next_index.clear();
        self.match_index.clear();
        self.tracking.clear();
        self.seen.clear();
        self.replaced.clear();
        self.sync_progress();
        self.log.append_new(self.current_term, Vec::new());
        self.advance_commit_index();
    }

    /// Leader-only: appends a client command to the local log. Returns its
    /// index. It is **not** committed yet unless this is a single-node
    /// cluster; the entry commits once a majority has replicated it.
    pub fn append_as_leader(&mut self, command: Vec<u8>) -> Result<u64, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader);
        }
        if command.is_empty() {
            return Err(ConsensusError::EmptyCommand);
        }
        if is_config_command(&command) {
            return Err(ConsensusError::ReservedCommand);
        }
        let index = self.log.append_new(self.current_term, command);
        self.advance_commit_index();
        Ok(index)
    }

    /// Leader-only: builds the next AppendEntries message for `peer`
    /// (starting at that peer's `next_index`), or `None` if this node is not
    /// the leader or `peer` is unknown.
    pub fn build_append_entries(&self, peer: u64) -> Option<AppendEntriesRequest> {
        if self.role != Role::Leader {
            return None;
        }
        let next = *self.next_index.get(&peer)?;
        if next <= self.log.snapshot_index() {
            // The entries this follower needs were compacted away: it needs
            // a snapshot instead (see `needs_snapshot`).
            return None;
        }
        let prev_log_index = next.saturating_sub(1);
        Some(AppendEntriesRequest {
            term: self.current_term,
            leader_id: self.node_id,
            prev_log_index,
            prev_log_term: self.log.term_at(prev_log_index),
            entries: self.log.entries_range_within(
                next,
                MAX_ENTRIES_PER_APPEND,
                MAX_BYTES_PER_APPEND,
            ),
            leader_commit: self.commit_index,
        })
    }

    /// Leader-only: folds a follower's reply into replication progress.
    ///
    /// `sent_term`, `sent_prev_index` and `sent_len` describe the request the
    /// reply answers, so replies that arrive late, duplicated or reordered
    /// are handled correctly (progress only ever moves forward on success,
    /// and a rejection only backs up once per request). `sent_tracking` is
    /// [`tracking_of`](Self::tracking_of) the peer when the request was sent:
    /// an answer from before the peer was replaced changes nothing.
    pub fn handle_append_entries_response(
        &mut self,
        peer: u64,
        sent_tracking: u64,
        sent_term: u64,
        sent_prev_index: u64,
        sent_len: u64,
        resp: AppendEntriesResponse,
    ) -> ReplicationOutcome {
        let mut outcome = ReplicationOutcome::default();

        // A higher term anywhere means we are no longer the leader.
        self.step_down_if_stale(resp.term);
        if self.role != Role::Leader
            || sent_term != self.current_term
            || resp.term != self.current_term
            || sent_tracking != self.tracking_of(peer)
        {
            return outcome;
        }
        self.note_instance(peer, resp.instance);
        let (Some(matched), Some(next)) = (
            self.match_index.get_mut(&peer),
            self.next_index.get_mut(&peer),
        ) else {
            return outcome;
        };

        if resp.success {
            let acked = sent_prev_index + sent_len;
            if acked > *matched {
                *matched = acked;
            }
            if *matched + 1 > *next {
                *next = *matched + 1;
            }
            let matched_now = *matched;
            outcome.commit_advanced = self.advance_commit_index();
            self.record_instances();
            self.prune_retiring();
            outcome.retry_now = self.role == Role::Leader && self.log.last_index() > matched_now;
        } else if sent_prev_index + 1 == *next && *next > 1 {
            // The follower's log doesn't contain our prev entry: back up one
            // step, or straight to the end of its log if that is further
            // back, and try again. (Only if this reply answers the request we
            // most recently built, so duplicates don't over-decrement.)
            let end = resp.match_index.unwrap_or(u64::MAX);
            *next = (*next - 1).min(end.saturating_add(1));
            outcome.retry_now = true;
        }
        outcome
    }

    // -----------------------------------------------------------------
    // Snapshots and log compaction
    // -----------------------------------------------------------------

    /// Index of the last log entry covered by this node's snapshot (0 if none).
    pub fn snapshot_index(&self) -> u64 {
        self.log.snapshot_index()
    }

    /// Records that the state machine has taken a snapshot covering the log
    /// up to `upto`, and discards those entries. Only entries that have been
    /// **applied** may be compacted: the snapshot is the state machine's
    /// state, so it cannot cover anything the state machine has not seen.
    /// Compacting at or below the current base does nothing.
    ///
    /// The snapshot itself must already be durable before this is called;
    /// this only forgets the log entries it replaces.
    pub fn compact(&mut self, upto: u64) -> Result<(), SnapshotError> {
        if upto <= self.log.snapshot_index() {
            return Ok(());
        }
        if upto > self.last_applied {
            return Err(SnapshotError::NotApplied {
                upto,
                last_applied: self.last_applied,
            });
        }
        let term = self.log.term_at(upto);
        // The configuration as of `upto` goes with the snapshot.
        let mut base = None;
        let mut i = upto;
        while i > self.log.snapshot_index() && base.is_none() {
            if let Some(entry) = self.log.get(i)
                && is_config_command(&entry.command)
            {
                base = Membership::decode(&entry.command).ok();
            }
            i -= 1;
        }
        self.log.compact_to(upto, term)?;
        if let Some(m) = base {
            self.base_membership = m;
        }
        self.base_from_snapshot = true;
        if self.membership_at.0 <= upto {
            self.membership_at = (0, 0);
        }
        Ok(())
    }

    /// Leader-only: does `peer` need a snapshot because the entries it is
    /// missing were compacted away? When this is true,
    /// [`build_append_entries`](Self::build_append_entries) returns `None`.
    pub fn needs_snapshot(&self, peer: u64) -> bool {
        self.role == Role::Leader
            && self
                .next_index
                .get(&peer)
                .is_some_and(|&next| next <= self.log.snapshot_index())
    }

    /// Leader-only: the snapshot message for `peer`, carrying `data` (the
    /// state machine as of this node's snapshot index, which the caller
    /// holds). `None` if this node is not the leader or `peer` does not need
    /// one.
    pub fn build_install_snapshot(
        &self,
        peer: u64,
        data: Vec<u8>,
    ) -> Option<InstallSnapshotRequest> {
        if !self.needs_snapshot(peer) {
            return None;
        }
        Some(InstallSnapshotRequest {
            term: self.current_term,
            leader_id: self.node_id,
            last_included_index: self.log.snapshot_index(),
            last_included_term: self.log.snapshot_term(),
            membership: Some(self.base_membership.clone()),
            instances: self.base_membership.instances.clone(),
            data,
        })
    }

    /// Leader-only: folds a follower's reply to a snapshot into replication
    /// progress. `sent_term` and `sent_index` describe the request being
    /// answered, so late or duplicated replies are harmless; `sent_tracking`
    /// is as in
    /// [`handle_append_entries_response`](Self::handle_append_entries_response).
    pub fn handle_install_snapshot_response(
        &mut self,
        peer: u64,
        sent_tracking: u64,
        sent_term: u64,
        sent_index: u64,
        resp: InstallSnapshotResponse,
    ) -> ReplicationOutcome {
        let mut outcome = ReplicationOutcome::default();
        self.step_down_if_stale(resp.term);
        if self.role != Role::Leader
            || sent_term != self.current_term
            || resp.term != self.current_term
            || sent_tracking != self.tracking_of(peer)
            || !resp.success
        {
            return outcome;
        }
        self.note_instance(peer, resp.instance);
        let (Some(matched), Some(next)) = (
            self.match_index.get_mut(&peer),
            self.next_index.get_mut(&peer),
        ) else {
            return outcome;
        };
        // Conservative on both sides: never more than we actually sent, and
        // never more than the follower claims to hold.
        let acked = sent_index.min(resp.match_index);
        if acked > *matched {
            *matched = acked;
        }
        if *matched + 1 > *next {
            *next = *matched + 1;
        }
        let matched_now = *matched;
        outcome.commit_advanced = self.advance_commit_index();
        self.record_instances();
        self.prune_retiring();
        outcome.retry_now = self.role == Role::Leader && self.log.last_index() > matched_now;
        outcome
    }

    /// Follower-side: decides what a leader's snapshot means for this node.
    ///
    /// * A stale term is rejected.
    /// * A snapshot at or below what this node has already **applied** is
    ///   acknowledged and ignored: installing it would roll the state machine
    ///   back, and the log already holds what is needed.
    /// * Otherwise the snapshot moves the node forward. The log keeps its
    ///   entries after the snapshot if it agrees with the snapshot's last
    ///   entry, and is discarded entirely if not; the commit and applied
    ///   indices jump to the snapshot's index. The caller must then install
    ///   `req.data` (see [`SnapshotDecision::install`]).
    pub fn handle_install_snapshot(&mut self, req: &InstallSnapshotRequest) -> SnapshotDecision {
        self.step_down_if_stale(req.term);
        let index = req.last_included_index;

        if req.term < self.current_term {
            return SnapshotDecision {
                response: InstallSnapshotResponse {
                    instance: self.instance,
                    term: self.current_term,
                    success: false,
                    match_index: 0,
                },
                install: false,
            };
        }
        // A valid leader for this term.
        self.role = Role::Follower;
        self.pre_votes = None;
        self.leader_id = Some(req.leader_id);

        if index <= self.last_applied {
            return SnapshotDecision {
                response: InstallSnapshotResponse {
                    instance: self.instance,
                    term: self.current_term,
                    success: true,
                    match_index: index,
                },
                install: false,
            };
        }

        self.log
            .install_snapshot_base(index, req.last_included_term);
        self.commit_index = self.commit_index.max(index);
        self.last_applied = index;
        if let Some(m) = &req.membership {
            self.base_membership = m.clone();
            self.base_membership.instances = req.instances.clone();
        }
        self.base_from_snapshot = true;
        self.refresh_membership();
        SnapshotDecision {
            response: InstallSnapshotResponse {
                instance: self.instance,
                term: self.current_term,
                success: true,
                match_index: index,
            },
            install: true,
        }
    }

    /// Leader-only: moves `commit_index` to the highest index replicated on
    /// a majority **whose entry is from the current term**. (Counting
    /// replicas of an older-term entry is not safe; the no-op appended by
    /// `on_elected` is what unlocks committing those.) Returns whether the
    /// index advanced.
    ///
    /// "A majority" is a quorum of the configuration in force: during a
    /// membership change, a majority of the old voters and of the new ones.
    /// A leader that is not itself a voter does not count its own copy.
    /// Committing a joint configuration makes the leader append the final
    /// one; committing a final one that leaves the leader out makes it step
    /// down.
    pub fn advance_commit_index(&mut self) -> bool {
        let mut advanced = false;
        while self.try_advance_commit_index() {
            advanced = true;
            // Loop again only if it appended something, which a single-voter
            // leader can commit at once.
            if !self.after_commit() {
                break;
            }
        }
        advanced
    }

    fn try_advance_commit_index(&mut self) -> bool {
        if self.role != Role::Leader {
            return false;
        }
        let mut n = self.log.last_index();
        while n > self.commit_index {
            if self.log.term_at(n) == self.current_term {
                let replicated = |id: u64| {
                    id == self.node_id
                        || (self.counts(id) && self.match_index.get(&id).is_some_and(|&m| m >= n))
                };
                if self.membership.has_quorum(replicated) {
                    self.commit_index = n;
                    return true;
                }
            }
            n -= 1;
        }
        false
    }

    /// Entries that became committed since the last call, in log order,
    /// exactly once each. Advances `last_applied`. This is the "apply loop"
    /// the state machine (the API's storage) consumes.
    pub fn take_newly_committed(&mut self) -> Vec<LogEntry> {
        let mut out = Vec::new();
        while self.last_applied < self.commit_index {
            self.last_applied += 1;
            if let Some(entry) = self.log.get(self.last_applied) {
                out.push(entry.clone());
            }
        }
        out
    }

    /// Leader-only progress for `peer`, exposed for tests and diagnostics.
    pub fn replication_progress(&self, peer: u64) -> Option<(u64, u64)> {
        Some((*self.next_index.get(&peer)?, *self.match_index.get(&peer)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers to requests sent since the peer was last tracked anew.
    impl RaftState {
        fn append_answer(
            &mut self,
            peer: u64,
            sent_term: u64,
            sent_prev_index: u64,
            sent_len: u64,
            resp: AppendEntriesResponse,
        ) -> ReplicationOutcome {
            let tracking = self.tracking_of(peer);
            self.handle_append_entries_response(
                peer,
                tracking,
                sent_term,
                sent_prev_index,
                sent_len,
                resp,
            )
        }
        fn snapshot_answer(
            &mut self,
            peer: u64,
            sent_term: u64,
            sent_index: u64,
            resp: InstallSnapshotResponse,
        ) -> ReplicationOutcome {
            let tracking = self.tracking_of(peer);
            self.handle_install_snapshot_response(peer, tracking, sent_term, sent_index, resp)
        }
    }
    use crate::rpc::AppendEntriesRequest;

    #[test]
    fn grants_vote_to_first_candidate_in_a_new_term() {
        let mut follower = RaftState::new(1);
        let req = RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        };
        let resp = follower.handle_request_vote(req);
        assert!(resp.vote_granted);
        assert_eq!(follower.voted_for, Some(2));
    }

    #[test]
    fn denies_second_candidate_in_the_same_term() {
        let mut follower = RaftState::new(1);
        follower.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        let resp = follower.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(!resp.vote_granted);
    }

    #[test]
    fn regrants_vote_to_same_candidate_on_retry() {
        let mut follower = RaftState::new(1);
        follower.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        let resp = follower.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(resp.vote_granted);
    }

    #[test]
    fn denies_vote_for_stale_term() {
        let mut follower = RaftState::new(1);
        follower.current_term = 5;
        let resp = follower.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 3,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(!resp.vote_granted);
        assert_eq!(resp.term, 5);
    }

    #[test]
    fn denies_vote_when_candidate_log_is_behind() {
        let mut follower = RaftState::new(1);
        follower.log.append_new(1, vec![1]);
        follower.log.append_new(2, vec![2]);
        let req = RequestVoteRequest {
            instance: None,
            term: 3,
            candidate_id: 2,
            last_log_index: 5,
            last_log_term: 1,
            pre_vote: false,
        };
        let resp = follower.handle_request_vote(req);
        assert!(!resp.vote_granted);
    }

    #[test]
    fn higher_term_forces_step_down_and_clears_prior_vote() {
        let mut node = RaftState::new(1);
        node.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert_eq!(node.voted_for, Some(2));

        let resp = node.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 2,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(resp.vote_granted);
        assert_eq!(node.current_term, 2);
        assert_eq!(node.voted_for, Some(3));
    }

    #[test]
    fn append_entries_advances_commit_index_up_to_leader_commit() {
        let mut follower = RaftState::new(1);
        let req = AppendEntriesRequest {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                crate::log::LogEntry {
                    term: 1,
                    index: 1,
                    command: vec![1],
                },
                crate::log::LogEntry {
                    term: 1,
                    index: 2,
                    command: vec![2],
                },
            ],
            leader_commit: 1,
        };
        let resp = follower.handle_append_entries(req);
        assert!(resp.success);
        assert_eq!(follower.commit_index, 1);
    }

    #[test]
    fn commit_index_never_exceeds_locally_known_entries() {
        let mut follower = RaftState::new(1);
        let req = AppendEntriesRequest {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![crate::log::LogEntry {
                term: 1,
                index: 1,
                command: vec![1],
            }],
            leader_commit: 10,
        };
        let resp = follower.handle_append_entries(req);
        assert!(resp.success);
        assert_eq!(follower.commit_index, 1);
    }

    #[test]
    fn append_entries_with_stale_term_is_rejected() {
        let mut follower = RaftState::new(1);
        follower.current_term = 5;
        let req = AppendEntriesRequest {
            term: 3,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: 0,
        };
        let resp = follower.handle_append_entries(req);
        assert!(!resp.success);
        assert_eq!(resp.term, 5);
    }

    #[test]
    fn candidate_steps_down_on_append_entries_from_current_term_leader() {
        let mut node = RaftState::new(1);
        node.become_candidate();
        assert_eq!(node.role, Role::Candidate);

        let req = AppendEntriesRequest {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: 0,
        };
        node.handle_append_entries(req);
        assert_eq!(node.role, Role::Follower);
    }

    #[test]
    fn three_node_election_reaches_majority_and_becomes_leader() {
        let mut candidate = RaftState::new(1);
        candidate.set_bootstrap_membership(Membership::from_ids([1, 2, 3]).unwrap());
        let vote_req = candidate.become_candidate();
        assert_eq!(candidate.current_term, 1);
        assert_eq!(candidate.role, Role::Candidate);

        let mut follower_a = RaftState::new(2);
        let mut follower_b = RaftState::new(3);

        let resp_a = follower_a.handle_request_vote(vote_req.clone());
        let resp_b = follower_b.handle_request_vote(vote_req.clone());
        assert!(resp_a.vote_granted && resp_b.vote_granted);

        let reached_majority = candidate.record_vote(resp_a, 2);
        assert!(reached_majority);
        candidate.become_leader();
        assert_eq!(candidate.role, Role::Leader);
    }

    #[test]
    fn split_vote_leaves_neither_candidate_with_a_majority() {
        let mut follower_a = RaftState::new(4);
        let mut follower_b = RaftState::new(5);

        let vote_req_2 = RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        };
        follower_a.handle_request_vote(vote_req_2.clone());
        follower_b.handle_request_vote(vote_req_2);

        let mut candidate_3 = RaftState::new(3);
        candidate_3.current_term = 1;
        candidate_3.role = Role::Candidate;
        candidate_3.voted_for = Some(3);

        let vote_req_3 = RequestVoteRequest {
            instance: None,
            term: 1,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        };
        let resp_a = follower_a.handle_request_vote(vote_req_3.clone());
        let resp_b = follower_b.handle_request_vote(vote_req_3);

        assert!(!resp_a.vote_granted);
        assert!(!resp_b.vote_granted);
    }

    #[test]
    fn restore_brings_back_term_vote_and_log_as_a_fresh_follower() {
        let persisted = PersistedState {
            term: 9,
            voted_for: Some(3),
            entries: vec![
                LogEntry {
                    term: 2,
                    index: 1,
                    command: vec![1],
                },
                LogEntry {
                    term: 9,
                    index: 2,
                    command: vec![2],
                },
            ],
            ..PersistedState::default()
        };
        let s = RaftState::restore(1, persisted).unwrap();
        assert_eq!(
            (s.current_term, s.voted_for, s.role),
            (9, Some(3), Role::Follower)
        );
        assert_eq!((s.log.last_index(), s.log.last_term()), (2, 9));
        assert_eq!((s.commit_index, s.last_applied), (0, 0));
    }

    #[test]
    fn a_restored_node_cannot_vote_twice_in_the_term_it_already_voted_in() {
        let mut s = RaftState::restore(
            1,
            PersistedState {
                term: 4,
                voted_for: Some(2),
                entries: vec![],
                ..PersistedState::default()
            },
        )
        .unwrap();
        let other = s.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 4,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(
            !other.vote_granted,
            "the vote for node 2 in term 4 survived the restart"
        );
        let same = s.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 4,
            candidate_id: 2,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert!(same.vote_granted);
    }

    // ---- Phase 14: leader replication ----

    fn leader_of(node_id: u64, term: u64, peers: &[u64]) -> RaftState {
        let mut s = RaftState::new(node_id);
        s.set_bootstrap_membership(
            Membership::from_ids(peers.iter().copied().chain([node_id])).unwrap(),
        );
        s.current_term = term - 1;
        s.become_candidate();
        s.become_leader();
        s.on_elected();
        s
    }

    fn ok(match_index: u64, term: u64) -> AppendEntriesResponse {
        AppendEntriesResponse {
            instance: None,
            term,
            success: true,
            match_index: Some(match_index),
        }
    }
    fn rejected(term: u64) -> AppendEntriesResponse {
        AppendEntriesResponse {
            instance: None,
            term,
            success: false,
            match_index: None,
        }
    }

    #[test]
    fn on_elected_appends_a_noop_and_starts_every_peer_at_the_log_end() {
        let s = leader_of(1, 1, &[2, 3]);
        assert_eq!(s.log.last_index(), 1);
        assert!(s.log.get(1).unwrap().is_noop());
        assert_eq!(s.log.get(1).unwrap().term, 1);
        assert_eq!(s.replication_progress(2), Some((1, 0)));
        assert_eq!(s.peers(), vec![2, 3]);
        assert_eq!(s.commit_index, 0, "a 3-node leader cannot commit alone");
    }

    #[test]
    fn a_single_node_leader_commits_its_own_entries_immediately() {
        let mut s = leader_of(1, 1, &[]);
        assert_eq!(
            s.commit_index, 1,
            "the no-op is committed by the lone node's own vote"
        );
        let idx = s.append_as_leader(b"x".to_vec()).unwrap();
        assert_eq!(idx, 2);
        assert_eq!(s.commit_index, 2);
        let applied: Vec<u64> = s.take_newly_committed().iter().map(|e| e.index).collect();
        assert_eq!(applied, vec![1, 2]);
        assert!(
            s.take_newly_committed().is_empty(),
            "each entry is delivered exactly once"
        );
    }

    #[test]
    fn only_the_leader_accepts_commands_and_empty_commands_are_reserved() {
        let mut follower = RaftState::new(2);
        assert!(matches!(
            follower.append_as_leader(b"x".to_vec()),
            Err(ConsensusError::NotLeader)
        ));
        let mut leader = leader_of(1, 1, &[2, 3]);
        assert!(matches!(
            leader.append_as_leader(vec![]),
            Err(ConsensusError::EmptyCommand)
        ));
    }

    #[test]
    fn the_leader_sends_each_peer_entries_from_its_own_next_index() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.append_as_leader(b"a".to_vec()).unwrap();
        s.append_as_leader(b"b".to_vec()).unwrap();

        let req = s.build_append_entries(2).unwrap();
        assert_eq!((req.prev_log_index, req.prev_log_term), (0, 0));
        assert_eq!(req.entries.len(), 3, "no-op + a + b");
        assert_eq!(req.leader_commit, 0);

        // After peer 2 acknowledges everything, the next message is a heartbeat.
        s.append_answer(2, 1, 0, 3, ok(3, 1));
        let hb = s.build_append_entries(2).unwrap();
        assert_eq!((hb.prev_log_index, hb.prev_log_term), (3, 1));
        assert!(hb.entries.is_empty());

        // Peer 3 hasn't acked anything, so it still gets the full backlog.
        assert_eq!(s.build_append_entries(3).unwrap().entries.len(), 3);
        assert!(s.build_append_entries(99).is_none(), "unknown peer");
        assert!(
            RaftState::new(1).build_append_entries(2).is_none(),
            "not a leader"
        );
    }

    #[test]
    fn a_single_append_never_carries_more_than_the_batch_limit() {
        let mut s = leader_of(1, 1, &[2, 3]);
        for i in 0..(MAX_ENTRIES_PER_APPEND + 10) {
            s.append_as_leader(vec![(i % 250) as u8 + 1]).unwrap();
        }
        assert_eq!(
            s.build_append_entries(2).unwrap().entries.len(),
            MAX_ENTRIES_PER_APPEND
        );
    }

    #[test]
    fn an_entry_commits_exactly_when_a_majority_has_it() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.append_as_leader(b"a".to_vec()).unwrap(); // index 2

        let out = s.append_answer(2, 1, 0, 2, ok(2, 1));
        assert!(
            out.commit_advanced,
            "leader + one peer is a majority of three"
        );
        assert_eq!(s.commit_index, 2);

        // The second peer acknowledging later changes nothing further.
        let out = s.append_answer(3, 1, 0, 2, ok(2, 1));
        assert!(!out.commit_advanced);
        assert_eq!(s.commit_index, 2);
    }

    #[test]
    fn five_node_leader_needs_three_replicas_not_two() {
        let mut s = leader_of(1, 1, &[2, 3, 4, 5]);
        s.append_as_leader(b"a".to_vec()).unwrap(); // index 2
        s.append_answer(2, 1, 0, 2, ok(2, 1));
        assert_eq!(s.commit_index, 0, "2 of 5 is not a majority");
        s.append_answer(3, 1, 0, 2, ok(2, 1));
        assert_eq!(s.commit_index, 2, "3 of 5 is");
    }

    #[test]
    fn entries_from_an_older_term_are_not_committed_by_counting_replicas() {
        // Raft paper, figure 8: a leader must not treat an old-term entry as
        // committed just because a majority holds it.
        let mut s = RaftState::new(1);
        s.set_bootstrap_membership(Membership::from_ids([1, 2, 3]).unwrap());
        s.log.append_new(1, b"old".to_vec()); // index 1, term 1
        s.current_term = 1;
        s.become_candidate(); // term 2
        s.become_leader();
        s.on_elected(); // appends the term-2 no-op at index 2

        // A majority acknowledges only the old entry.
        s.append_answer(2, 2, 0, 1, ok(1, 2));
        assert_eq!(
            s.commit_index, 0,
            "index 1 is from term 1; it must not commit by replica count"
        );

        // Once a majority holds the current-term no-op, both commit together.
        s.append_answer(2, 2, 0, 2, ok(2, 2));
        assert_eq!(s.commit_index, 2);
    }

    #[test]
    fn a_rejection_backs_up_exactly_one_step_and_asks_for_a_retry() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.append_as_leader(b"a".to_vec()).unwrap();
        s.append_as_leader(b"b".to_vec()).unwrap(); // log: 1..=3, next_index[2] = 1

        // Pretend peer 2 had been caught up to 3, then we learn it lacks entry 3.
        s.append_answer(2, 1, 0, 3, ok(3, 1));
        assert_eq!(s.replication_progress(2), Some((4, 3)));
        let out = s.append_answer(2, 1, 3, 0, rejected(1));
        assert!(out.retry_now);
        assert_eq!(s.replication_progress(2).unwrap().0, 3);

        // A duplicate of the same rejection must not back up again.
        let out = s.append_answer(2, 1, 3, 0, rejected(1));
        assert!(!out.retry_now);
        assert_eq!(s.replication_progress(2).unwrap().0, 3);
    }

    #[test]
    fn an_append_is_bounded_in_bytes_but_always_carries_one_entry() {
        let mut s = leader_of(1, 1, &[2, 3]);
        let half = MAX_BYTES_PER_APPEND / 2;
        let first = s.log.last_index() + 1;
        for size in [half, half, 1, MAX_BYTES_PER_APPEND * 3, 1] {
            s.append_as_leader(vec![7; size]).unwrap();
        }
        let mut batches = Vec::new();
        let mut next = first;
        while next <= s.log.last_index() {
            s.next_index.insert(2, next);
            let n = s.build_append_entries(2).unwrap().entries.len() as u64;
            assert!(n > 0, "an entry that is too large alone must still go");
            batches.push(n);
            next += n;
        }
        // Two halves fill a batch; the large one travels by itself.
        assert_eq!(batches, vec![2, 1, 1, 1]);
    }

    #[test]
    fn next_index_never_drops_below_one() {
        let mut s = leader_of(1, 1, &[2, 3]);
        let out = s.append_answer(2, 1, 0, 0, rejected(1));
        assert!(!out.retry_now);
        assert_eq!(s.replication_progress(2).unwrap().0, 1);
    }

    #[test]
    fn late_or_reordered_acks_never_move_progress_backwards() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.append_as_leader(b"a".to_vec()).unwrap();
        s.append_as_leader(b"b".to_vec()).unwrap();
        s.append_answer(2, 1, 0, 3, ok(3, 1));
        // An older, smaller ack arrives afterwards.
        s.append_answer(2, 1, 0, 1, ok(1, 1));
        assert_eq!(s.replication_progress(2), Some((4, 3)));
    }

    #[test]
    fn a_reply_with_a_higher_term_deposes_the_leader() {
        let mut s = leader_of(1, 1, &[2, 3]);
        let out = s.append_answer(
            2,
            1,
            0,
            1,
            AppendEntriesResponse {
                instance: None,
                term: 5,
                success: false,
                match_index: None,
            },
        );
        assert_eq!(out, ReplicationOutcome::default());
        assert_eq!(s.role, Role::Follower);
        assert_eq!(s.current_term, 5);
    }

    #[test]
    fn a_reply_to_a_request_from_an_earlier_term_is_ignored() {
        let mut s = leader_of(1, 3, &[2, 3]);
        let before = s.replication_progress(2);
        let out = s.append_answer(2, 2, 0, 1, ok(1, 2));
        assert_eq!(out, ReplicationOutcome::default());
        assert_eq!(s.replication_progress(2), before);
        assert_eq!(s.role, Role::Leader);
    }

    #[test]
    fn a_stale_rejection_from_an_earlier_leadership_does_not_back_up_progress() {
        // We lead term 3. A follower now at term 3 answers a request we sent
        // back in term 2 (during an earlier leadership) with a rejection. It
        // says nothing about our current log, so it must not move next_index.
        let mut s = leader_of(1, 3, &[2, 3]);
        s.append_answer(2, 3, 0, 1, ok(1, 3));
        assert_eq!(s.replication_progress(2), Some((2, 1)));

        let out = s.append_answer(2, 2, 1, 0, rejected(3));
        assert_eq!(out, ReplicationOutcome::default());
        assert_eq!(
            s.replication_progress(2),
            Some((2, 1)),
            "progress must be untouched"
        );
    }

    #[test]
    fn a_follower_that_is_still_behind_is_asked_to_continue() {
        let mut s = leader_of(1, 1, &[2, 3]);
        for i in 0..5u8 {
            s.append_as_leader(vec![i + 1]).unwrap();
        }
        // The peer acknowledged only the first 2 of 6 entries.
        let out = s.append_answer(2, 1, 0, 2, ok(2, 1));
        assert!(out.retry_now);
        assert_eq!(s.replication_progress(2), Some((3, 2)));
    }

    #[test]
    fn a_new_leader_forgets_the_previous_terms_replication_progress() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.append_as_leader(b"a".to_vec()).unwrap();
        s.append_answer(2, 1, 0, 2, ok(2, 1));
        // Lose leadership, then win again in a later term.
        s.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 2,
            candidate_id: 3,
            last_log_index: 9,
            last_log_term: 9,
            pre_vote: false,
        });
        assert_eq!(s.role, Role::Follower);
        s.become_candidate();
        s.become_leader();
        s.on_elected();
        assert_eq!(
            s.replication_progress(2).unwrap().1,
            0,
            "match_index must restart from zero"
        );
    }

    // ---- snapshots and log compaction ----------------------------------

    fn e(term: u64, index: u64) -> LogEntry {
        LogEntry {
            term,
            index,
            command: vec![index as u8],
        }
    }

    /// A leader at term 1 over peers 2 and 3 whose log holds the no-op plus
    /// five commands (indices 1..=6), all committed through peer 2 and applied.
    fn leader_with_applied_log() -> RaftState {
        let mut s = leader_of(1, 1, &[2, 3]);
        for c in 1..=5u8 {
            s.append_as_leader(vec![c]).unwrap();
        }
        s.append_answer(2, 1, 0, 6, ok(6, 1));
        assert_eq!(s.commit_index, 6);
        assert_eq!(s.take_newly_committed().len(), 6);
        s
    }

    /// A follower at `term` holding `terms` as log entries 1.., nothing
    /// committed or applied yet.
    fn follower_with(term: u64, terms: &[u64]) -> RaftState {
        let entries = terms
            .iter()
            .enumerate()
            .map(|(i, &t)| e(t, i as u64 + 1))
            .collect();
        RaftState::restore(
            2,
            PersistedState {
                term,
                entries,
                ..PersistedState::default()
            },
        )
        .unwrap()
    }

    fn snapshot_req(term: u64, index: u64, last_term: u64) -> InstallSnapshotRequest {
        InstallSnapshotRequest {
            instances: Default::default(),
            term,
            leader_id: 1,
            last_included_index: index,
            last_included_term: last_term,
            membership: None,
            data: vec![1, 2, 3],
        }
    }

    #[test]
    fn only_applied_entries_may_be_compacted() {
        let mut s = leader_of(1, 1, &[2, 3]);
        for c in 1..=5u8 {
            s.append_as_leader(vec![c]).unwrap();
        }
        s.append_answer(2, 1, 0, 6, ok(6, 1));
        assert_eq!(s.commit_index, 6);

        // Committed but not yet handed to the state machine.
        assert!(matches!(
            s.compact(3),
            Err(SnapshotError::NotApplied {
                upto: 3,
                last_applied: 0
            })
        ));
        assert_eq!(
            s.snapshot_index(),
            0,
            "a refused compaction changes nothing"
        );

        s.take_newly_committed();
        s.compact(4).unwrap();
        assert_eq!(s.snapshot_index(), 4);
        assert!(matches!(
            s.compact(9),
            Err(SnapshotError::NotApplied { upto: 9, .. })
        ));
        s.compact(4).unwrap(); // idempotent
        s.compact(2).unwrap(); // already covered: nothing to do
        assert_eq!(s.snapshot_index(), 4);
    }

    #[test]
    fn replication_carries_on_normally_after_compaction() {
        let mut s = leader_with_applied_log();
        s.compact(6).unwrap();
        let idx = s.append_as_leader(b"after".to_vec()).unwrap();
        assert_eq!(idx, 7, "numbering continues past the compacted prefix");

        // Peer 2 is at 6, so it gets an ordinary AppendEntries whose prev
        // entry is the snapshot's last entry.
        assert!(!s.needs_snapshot(2));
        let req = s.build_append_entries(2).unwrap();
        assert_eq!((req.prev_log_index, req.prev_log_term), (6, 1));
        assert_eq!(req.entries.len(), 1);

        let out = s.append_answer(2, 1, 6, 1, ok(7, 1));
        assert!(out.commit_advanced);
        assert_eq!(s.commit_index, 7);
    }

    #[test]
    fn a_follower_behind_the_snapshot_is_sent_a_snapshot_not_log_entries() {
        let mut s = leader_with_applied_log();
        s.compact(4).unwrap();

        // Peer 3 never acknowledged anything: it still needs entry 1.
        assert!(s.needs_snapshot(3));
        assert!(
            s.build_append_entries(3).is_none(),
            "there is no way to send it entries 1..=4 any more"
        );
        let req = s.build_install_snapshot(3, vec![9, 9]).unwrap();
        assert_eq!(
            (req.term, req.last_included_index, req.last_included_term),
            (1, 4, 1)
        );
        assert_eq!(req.data, vec![9, 9]);

        // Peer 2 is caught up, so no snapshot for it; and only leaders send them.
        assert!(!s.needs_snapshot(2));
        assert!(s.build_install_snapshot(2, vec![]).is_none());
        assert!(!s.needs_snapshot(99), "unknown peer");
        assert!(!RaftState::new(1).needs_snapshot(2), "not a leader");
    }

    #[test]
    fn a_snapshot_reply_moves_the_follower_forward_and_replication_resumes() {
        let mut s = leader_with_applied_log();
        s.compact(4).unwrap();
        let ack = InstallSnapshotResponse {
            instance: None,
            term: 1,
            success: true,
            match_index: 4,
        };
        let out = s.snapshot_answer(3, 1, 4, ack);
        assert!(out.retry_now, "entries 5 and 6 still have to follow");
        assert_eq!(s.replication_progress(3), Some((5, 4)));
        assert!(!s.needs_snapshot(3));

        let req = s.build_append_entries(3).unwrap();
        assert_eq!((req.prev_log_index, req.prev_log_term), (4, 1));
        assert_eq!(req.entries.len(), 2);
    }

    #[test]
    fn a_snapshot_reply_never_credits_more_than_was_sent_or_claimed() {
        let mut s = leader_with_applied_log();
        s.compact(4).unwrap();
        // The follower claims it holds up to 6, but we only sent up to 4.
        let boastful = InstallSnapshotResponse {
            instance: None,
            term: 1,
            success: true,
            match_index: 6,
        };
        s.snapshot_answer(3, 1, 4, boastful);
        assert_eq!(s.replication_progress(3), Some((5, 4)));
    }

    #[test]
    fn stale_or_rejected_snapshot_replies_change_nothing_and_a_higher_term_deposes() {
        let mut s = leader_with_applied_log();
        s.compact(4).unwrap();
        let before = s.replication_progress(3);

        let ok_reply = |term| InstallSnapshotResponse {
            instance: None,
            term,
            success: true,
            match_index: 4,
        };
        // A reply for an earlier leadership (wrong sent_term).
        s.snapshot_answer(3, 0, 4, ok_reply(1));
        // A rejection.
        let rejected = InstallSnapshotResponse {
            instance: None,
            term: 1,
            success: false,
            match_index: 0,
        };
        s.snapshot_answer(3, 1, 4, rejected);
        assert_eq!(s.replication_progress(3), before);

        // A reply from a newer term ends our leadership.
        s.snapshot_answer(3, 1, 4, ok_reply(9));
        assert_eq!(s.role, Role::Follower);
        assert_eq!(s.current_term, 9);
    }

    #[test]
    fn a_snapshot_from_a_stale_term_is_rejected() {
        let mut f = follower_with(5, &[1, 1]);
        let d = f.handle_install_snapshot(&snapshot_req(4, 10, 4));
        assert!(!d.install && !d.response.success);
        assert_eq!(d.response.term, 5, "the sender learns the newer term");
        assert_eq!(f.log.last_index(), 2, "nothing changed");
        assert_eq!(f.last_applied, 0);
    }

    #[test]
    fn a_snapshot_ahead_of_everything_replaces_the_log() {
        let mut f = follower_with(2, &[1, 1]);
        let d = f.handle_install_snapshot(&snapshot_req(2, 10, 2));
        assert!(d.install && d.response.success);
        assert_eq!(d.response.match_index, 10);
        assert_eq!((f.log.snapshot_index(), f.log.snapshot_term()), (10, 2));
        assert_eq!(f.log.last_index(), 10);
        assert!(f.log.entries_from(0).is_empty());
        assert_eq!((f.commit_index, f.last_applied), (10, 10));
        assert!(
            f.take_newly_committed().is_empty(),
            "the snapshot IS the applied state; nothing is replayed"
        );
    }

    #[test]
    fn a_snapshot_inside_a_matching_log_keeps_the_entries_after_it() {
        let mut f = follower_with(3, &[1, 1, 2, 2, 3]);
        let d = f.handle_install_snapshot(&snapshot_req(3, 3, 2));
        assert!(d.install);
        assert_eq!(f.log.snapshot_index(), 3);
        assert_eq!(f.log.last_index(), 5, "entries 4 and 5 agree and are kept");
        assert_eq!((f.commit_index, f.last_applied), (3, 3));
    }

    #[test]
    fn a_snapshot_that_contradicts_the_log_discards_all_of_it() {
        let mut f = follower_with(3, &[1, 1, 2, 2, 3]);
        let d = f.handle_install_snapshot(&snapshot_req(3, 3, 9));
        assert!(d.install);
        assert!(f.log.entries_from(0).is_empty(), "even entries 4 and 5 go");
        assert_eq!((f.log.last_index(), f.log.last_term()), (3, 9));
    }

    #[test]
    fn a_snapshot_at_or_below_what_is_applied_is_acknowledged_and_ignored() {
        let mut f = follower_with(1, &[1, 1, 1, 1, 1]);
        // Commit and apply up to 4 via the normal path.
        let hb = AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 5,
            prev_log_term: 1,
            entries: vec![],
            leader_commit: 4,
        };
        assert!(f.handle_append_entries(hb).success);
        assert_eq!(f.take_newly_committed().len(), 4);

        for index in [3, 4] {
            let d = f.handle_install_snapshot(&snapshot_req(1, index, 1));
            assert!(
                !d.install,
                "installing at {index} would roll the state back"
            );
            assert!(d.response.success);
            assert_eq!(d.response.match_index, index);
        }
        assert_eq!(f.log.snapshot_index(), 0);
        assert_eq!(f.last_applied, 4);

        // One past what is applied does install.
        assert!(f.handle_install_snapshot(&snapshot_req(1, 5, 1)).install);
    }

    #[test]
    fn a_snapshot_never_moves_the_commit_index_back_and_replays_what_it_does_not_cover() {
        // Entries 1..=5 are committed here but not yet applied.
        let mut f = follower_with(1, &[1, 1, 1, 1, 1]);
        let hb = AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 5,
            prev_log_term: 1,
            entries: vec![],
            leader_commit: 5,
        };
        assert!(f.handle_append_entries(hb).success);
        assert_eq!((f.commit_index, f.last_applied), (5, 0));

        // A snapshot at 3 replaces the state machine up to 3. Entries 4 and 5
        // are still committed, so exactly those two must be applied next.
        assert!(f.handle_install_snapshot(&snapshot_req(1, 3, 1)).install);
        assert_eq!(f.commit_index, 5, "commit never goes backwards");
        assert_eq!(f.last_applied, 3);
        let replay: Vec<u64> = f.take_newly_committed().iter().map(|x| x.index).collect();
        assert_eq!(replay, vec![4, 5]);
    }

    #[test]
    fn a_snapshot_from_the_current_leader_makes_a_candidate_a_follower_and_a_newer_term_resets_the_vote()
     {
        let mut f = follower_with(2, &[1]);
        f.become_candidate();
        assert_eq!(f.role, Role::Candidate);
        let term = f.current_term;
        assert!(
            f.handle_install_snapshot(&snapshot_req(term, 5, term))
                .install
        );
        assert_eq!(f.role, Role::Follower);

        let mut g = follower_with(2, &[1]);
        g.voted_for = Some(7);
        g.handle_install_snapshot(&snapshot_req(6, 5, 6));
        assert_eq!(g.current_term, 6);
        assert_eq!(g.voted_for, None, "a newer term clears the old vote");
    }

    #[test]
    fn restoring_with_a_snapshot_starts_applied_and_committed_at_the_snapshot() {
        let mut s = RaftState::restore(
            2,
            PersistedState {
                term: 5,
                snapshot_index: 7,
                snapshot_term: 3,
                entries: vec![e(3, 8), e(4, 9)],
                ..PersistedState::default()
            },
        )
        .unwrap();
        assert_eq!((s.commit_index, s.last_applied), (7, 7));
        assert_eq!((s.log.last_index(), s.log.last_term()), (9, 4));
        assert!(s.take_newly_committed().is_empty());
    }

    #[test]
    fn restoring_repairs_a_crash_between_writing_a_snapshot_and_trimming_the_log() {
        let terms = [1, 1, 2, 2, 3];
        let stored: Vec<LogEntry> = terms
            .iter()
            .enumerate()
            .map(|(i, &t)| e(t, i as u64 + 1))
            .collect();

        // The log still holds everything, and agrees with the snapshot.
        let agrees = RaftState::restore(
            2,
            PersistedState {
                term: 3,
                snapshot_index: 3,
                snapshot_term: 2,
                entries: stored.clone(),
                ..PersistedState::default()
            },
        )
        .unwrap();
        assert_eq!(agrees.log.snapshot_index(), 3);
        assert_eq!(agrees.log.last_index(), 5);
        assert_eq!(agrees.last_applied, 3);

        // The log is from a different history: the snapshot wins entirely.
        let contradicts = RaftState::restore(
            2,
            PersistedState {
                term: 3,
                snapshot_index: 3,
                snapshot_term: 9,
                entries: stored,
                ..PersistedState::default()
            },
        )
        .unwrap();
        assert!(contradicts.log.entries_from(0).is_empty());
        assert_eq!(contradicts.log.last_term(), 9);
        assert!(
            !contradicts.is_log_up_to_date(2, 5),
            "its log is now the snapshot's, whose last term is 9"
        );
    }

    #[test]
    fn a_leader_unaware_of_our_snapshot_can_still_replicate_to_us() {
        let mut f = RaftState::restore(
            2,
            PersistedState {
                term: 1,
                snapshot_index: 3,
                snapshot_term: 1,
                entries: vec![e(1, 4), e(1, 5)],
                ..PersistedState::default()
            },
        )
        .unwrap();
        // The leader believes we are at index 1, and resends 2..=6.
        let req = AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 1,
            prev_log_term: 1,
            entries: (2..=6).map(|i| e(1, i)).collect(),
            leader_commit: 6,
        };
        let resp = f.handle_append_entries(req);
        assert!(resp.success);
        assert_eq!(resp.match_index, Some(6));
        assert_eq!(f.log.last_index(), 6);
        assert_eq!(f.log.snapshot_index(), 3);
        let applied: Vec<u64> = f.take_newly_committed().iter().map(|x| x.index).collect();
        assert_eq!(
            applied,
            vec![4, 5, 6],
            "only entries above the snapshot are applied"
        );
    }

    // ---- Phase 42a: membership changes ----

    fn members(ids: &[u64]) -> Vec<Member> {
        ids.iter().map(|&id| Member::new(id, "")).collect()
    }

    /// Records that each of `peers` holds the leader's log up to `index`.
    fn ack_upto(s: &mut RaftState, peers: &[u64], index: u64) {
        let term = s.current_term;
        for &p in peers {
            s.append_answer(p, term, 0, index, ok(index, term));
        }
    }

    /// Leader 1 of {1,2,3} in term 2 that has committed its no-op.
    fn settled_leader() -> RaftState {
        let mut s = leader_of(1, 2, &[2, 3]);
        let last = s.log.last_index();
        ack_upto(&mut s, &[2], last);
        assert_eq!(s.commit_index, last);
        s
    }

    #[test]
    fn adding_nodes_goes_through_a_joint_configuration_that_needs_both_majorities() {
        let mut s = settled_leader();
        let joint_at = s.propose_membership(members(&[1, 2, 3, 4, 5])).unwrap();
        assert!(s.membership().is_joint());
        assert_eq!(s.membership_index(), joint_at);
        assert_eq!(
            s.peers(),
            vec![2, 3, 4, 5],
            "the new nodes get the log at once"
        );

        // {1,2} is a majority of the old voters but only 2 of the 5 new ones.
        ack_upto(&mut s, &[2], joint_at);
        assert!(s.commit_index < joint_at);
        ack_upto(&mut s, &[4], joint_at);
        assert_eq!(
            s.commit_index, joint_at,
            "{{1,2}} of the old and {{1,2,4}} of the new"
        );

        // The leader moved on to the final configuration by itself.
        assert!(!s.membership().is_joint());
        assert_eq!(s.membership_index(), joint_at + 1);
        assert!(s.commit_index < joint_at + 1);
        ack_upto(&mut s, &[2, 4], joint_at + 1);
        assert_eq!(s.commit_index, joint_at + 1);
        assert_eq!(
            s.membership(),
            &Membership::from_ids([1, 2, 3, 4, 5]).unwrap()
        );
        assert_eq!(s.role, Role::Leader);
    }

    #[test]
    fn a_leader_that_removes_itself_steps_down_once_the_final_configuration_commits() {
        let mut s = settled_leader();
        let joint_at = s.propose_membership(members(&[2, 3])).unwrap();
        // Old {1,2,3} has {1,2}; new {2,3} has only {2}.
        ack_upto(&mut s, &[2], joint_at);
        assert!(s.commit_index < joint_at);
        ack_upto(&mut s, &[3], joint_at);
        assert_eq!(s.commit_index, joint_at);
        assert_eq!(
            s.role,
            Role::Leader,
            "it leads until the final configuration commits"
        );

        // Its own copy no longer counts: one of {2,3} is not enough.
        let final_at = joint_at + 1;
        ack_upto(&mut s, &[2], final_at);
        assert!(s.commit_index < final_at);
        assert_eq!(s.role, Role::Leader);
        ack_upto(&mut s, &[3], final_at);
        assert_eq!(s.commit_index, final_at);
        assert_eq!(s.role, Role::Follower);
        assert!(
            !s.can_campaign(),
            "a removed node never stands for election"
        );
    }

    #[test]
    fn a_follower_uses_a_configuration_once_appended_and_drops_it_if_overwritten() {
        let old = Membership::from_ids([1, 2, 3]).unwrap();
        let joint = old.joint_to(members(&[1, 2, 3, 4])).unwrap();
        let mut f = RaftState::new(2);
        f.set_bootstrap_membership(old.clone());
        f.handle_append_entries(AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                term: 1,
                index: 1,
                command: joint.encode(),
            }],
            leader_commit: 0,
        });
        assert_eq!(f.membership(), &joint, "in force before it commits");
        assert_eq!(f.membership_index(), 1);

        // A leader of term 2 never had that entry and overwrites it.
        f.handle_append_entries(AppendEntriesRequest {
            term: 2,
            leader_id: 3,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                term: 2,
                index: 1,
                command: b"x".to_vec(),
            }],
            leader_commit: 0,
        });
        assert_eq!(f.membership(), &old);
        assert_eq!(f.membership_index(), 0);
    }

    #[test]
    fn membership_changes_are_refused_when_they_would_be_unsafe() {
        let mut follower = RaftState::new(2);
        assert!(matches!(
            follower.propose_membership(members(&[1])),
            Err(ConsensusError::NotLeader)
        ));
        // A brand-new leader has not committed an entry of its own term, so it
        // may not yet know the latest committed configuration.
        let mut fresh = leader_of(1, 2, &[2, 3]);
        assert!(matches!(
            fresh.propose_membership(members(&[1, 2])),
            Err(ConsensusError::MembershipChangeInProgress)
        ));

        let mut s = settled_leader();
        let last = s.log.last_index();
        assert!(matches!(
            s.propose_membership(vec![]),
            Err(ConsensusError::InvalidMembership(_))
        ));
        assert!(matches!(
            s.propose_membership(members(&[1, 1])),
            Err(ConsensusError::InvalidMembership(_))
        ));
        assert_eq!(
            s.propose_membership(members(&[3, 2, 1])).unwrap(),
            0,
            "the configuration already in force"
        );
        assert_eq!(s.log.last_index(), last, "nothing was appended");

        s.propose_membership(members(&[1, 2, 3, 4])).unwrap();
        assert!(matches!(
            s.propose_membership(members(&[1, 2])),
            Err(ConsensusError::MembershipChangeInProgress)
        ));
        assert!(matches!(
            s.append_as_leader(Membership::from_ids([9]).unwrap().encode()),
            Err(ConsensusError::ReservedCommand)
        ));
    }

    #[test]
    fn an_election_in_a_joint_configuration_needs_both_majorities() {
        let joint = Membership::from_ids([1, 2, 3])
            .unwrap()
            .joint_to(members(&[3, 4, 5]))
            .unwrap();
        let mut c = RaftState::new(3);
        c.set_bootstrap_membership(joint);
        c.become_candidate();
        let t = c.current_term;
        let yes = RequestVoteResponse {
            instance: None,
            term: t,
            vote_granted: true,
        };
        assert!(
            !c.record_vote(yes.clone(), 1),
            "{{1,3}}: the old majority only"
        );
        assert!(!c.election_won());
        assert!(
            c.record_vote(yes, 4),
            "{{1,3}} of the old and {{3,4}} of the new"
        );
    }

    #[test]
    fn removed_nodes_keep_getting_the_log_until_they_hold_their_removal() {
        let mut s = settled_leader();
        let joint_at = s.propose_membership(members(&[1, 2])).unwrap();
        ack_upto(&mut s, &[2], joint_at);
        assert_eq!(s.commit_index, joint_at);
        // The final configuration {1,2} is appended; 3 is out but not yet told.
        assert_eq!(s.peers(), vec![2, 3]);
        ack_upto(&mut s, &[2], joint_at + 1);
        assert_eq!(s.commit_index, joint_at + 1);
        assert_eq!(s.peers(), vec![2, 3], "3 does not hold its removal yet");
        ack_upto(&mut s, &[3], joint_at + 1);
        assert_eq!(s.peers(), vec![2]);
        assert!(s.replication_progress(3).is_none());
    }

    #[test]
    fn a_snapshot_carries_the_configuration_through_install_and_restart() {
        let mut s = settled_leader();
        let joint_at = s.propose_membership(members(&[1, 2, 3, 4])).unwrap();
        ack_upto(&mut s, &[2, 3], joint_at);
        ack_upto(&mut s, &[2, 3], joint_at + 1);
        let want = Membership::from_ids([1, 2, 3, 4]).unwrap();
        assert_eq!(s.membership(), &want);
        assert_eq!(s.commit_index, joint_at + 1);

        s.take_newly_committed();
        s.compact(joint_at + 1).unwrap();
        assert_eq!(s.snapshot_membership(), &want);
        assert_eq!(
            s.membership(),
            &want,
            "still in force once its entry is compacted"
        );
        assert_eq!(s.membership_index(), 0);

        // Node 4 never acknowledged anything, so it is sent the snapshot.
        let req = s
            .build_install_snapshot(4, b"img".to_vec())
            .expect("node 4 is behind the snapshot");
        assert_eq!(req.membership.as_ref(), Some(&want));
        let mut newcomer = RaftState::new(4);
        newcomer.set_bootstrap_membership(Membership::from_ids([1, 2, 3]).unwrap());
        assert!(
            !newcomer.can_campaign(),
            "not a voter until it hears otherwise"
        );
        assert!(newcomer.handle_install_snapshot(&req).install);
        assert_eq!(newcomer.membership(), &want);
        assert!(newcomer.can_campaign());

        // A restart keeps the snapshot's configuration, whatever peer list the
        // node is started with.
        let persisted = PersistedState {
            term: s.current_term,
            voted_for: s.voted_for,
            snapshot_index: s.snapshot_index(),
            snapshot_term: s.log.snapshot_term(),
            snapshot_data: Vec::new(),
            snapshot_membership: Some(want.clone()),
            entries: s.log.entries_from(0),
        };
        let mut back = RaftState::restore(1, persisted).unwrap();
        back.set_bootstrap_membership(Membership::from_ids([1, 2, 3]).unwrap());
        assert_eq!(back.membership(), &want);
    }

    /// Delivers appends from `leader` to `peer` until nothing is missing, and
    /// returns how many it took.
    fn deliver_until_caught_up(leader: &mut RaftState, peer: &mut RaftState) -> usize {
        for sent in 0..2000 {
            let id = peer.node_id;
            if leader.match_index[&id] == leader.log.last_index() {
                return sent;
            }
            let req = leader.build_append_entries(id).expect("no snapshot needed");
            let (term, prev, len) = (req.term, req.prev_log_index, req.entries.len() as u64);
            let resp = peer.handle_append_entries(req);
            leader.append_answer(id, term, prev, len, resp);
        }
        panic!("never caught up");
    }

    #[test]
    fn a_node_added_back_with_an_empty_disk_is_caught_up_from_scratch() {
        let mut s = leader_of(1, 1, &[2, 3]);
        for _ in 0..500 {
            s.append_as_leader(b"x".to_vec()).unwrap();
        }
        let last = s.log.last_index();
        for peer in [2, 3] {
            s.append_answer(peer, 1, 0, last, ok(last, 1));
        }
        // Node 3 dies, so it never confirms the entry that removes it.
        s.propose_membership(members(&[1, 2])).unwrap();
        while s.membership.is_joint() || s.commit_index < s.log.last_index() {
            let last = s.log.last_index();
            s.append_answer(2, 1, 0, last, ok(last, 1));
        }
        assert!(s.retiring.contains(&3));

        s.add_learner(3).unwrap();
        assert!(!s.retiring.contains(&3));
        assert_eq!(s.match_index[&3], 0, "the new disk holds nothing");
        let mut empty = RaftState::new(3);
        let sent = deliver_until_caught_up(&mut s, &mut empty);
        // One refusal, then full batches.
        assert_eq!(
            sent,
            1 + (s.log.last_index() as usize).div_ceil(MAX_ENTRIES_PER_APPEND)
        );
    }

    /// Leader 1 of {1,2,3} that has removed node 3, which stored everything
    /// but has not answered yet.
    fn leader_that_removed_node_3() -> RaftState {
        let mut s = leader_of(1, 1, &[2, 3]);
        for _ in 0..10 {
            s.append_as_leader(b"x".to_vec()).unwrap();
        }
        let last = s.log.last_index();
        ack_upto(&mut s, &[2], last);
        s.propose_membership(members(&[1, 2])).unwrap();
        while s.membership.is_joint() || s.commit_index < s.log.last_index() {
            let last = s.log.last_index();
            ack_upto(&mut s, &[2], last);
        }
        assert!(s.retiring.contains(&3));
        s
    }

    /// Late answers of every kind to requests sent while the peer was tracked
    /// as `old`: none may change anything, except that a higher term deposes.
    fn assert_late_answers_change_nothing(s: &mut RaftState, old: u64) {
        let last = s.log.last_index();
        let before = (s.replication_progress(3), s.commit_index);
        let mut refused = rejected(1);
        refused.match_index = Some(0);
        let snapshot = InstallSnapshotResponse {
            instance: None,
            term: 1,
            success: true,
            match_index: last,
        };
        let outs = [
            s.handle_append_entries_response(3, old, 1, 0, last, ok(last, 1)),
            // It answers the very position this leader would probe next.
            s.handle_append_entries_response(3, old, 1, last, 0, refused),
            s.handle_install_snapshot_response(3, old, 1, last, snapshot),
        ];
        for out in outs {
            assert!(!out.commit_advanced && !out.retry_now);
        }
        assert_eq!((s.replication_progress(3), s.commit_index), before);

        s.handle_append_entries_response(3, old, 1, 0, last, ok(last, 7));
        assert_eq!((s.role, s.current_term), (Role::Follower, 7));
    }

    #[test]
    fn a_late_answer_from_before_a_node_was_replaced_says_nothing_about_the_new_one() {
        let mut s = leader_that_removed_node_3();
        let old = s.tracking_of(3);
        s.add_learner(3).unwrap();
        assert_ne!(s.tracking_of(3), old);
        assert_late_answers_change_nothing(&mut s, old);
    }

    #[test]
    fn the_same_holds_when_the_node_is_added_back_without_being_a_learner_first() {
        let mut s = leader_that_removed_node_3();
        let old = s.tracking_of(3);
        s.propose_membership(members(&[1, 2, 3])).unwrap();
        assert_ne!(s.tracking_of(3), old);
        assert_eq!(s.match_index[&3], 0);
        assert_late_answers_change_nothing(&mut s, old);
    }

    #[test]
    fn a_learner_that_becomes_a_voter_keeps_what_it_has_confirmed() {
        let mut s = leader_that_removed_node_3();
        s.add_learner(3).unwrap();
        let tracking = s.tracking_of(3);
        let last = s.log.last_index();
        ack_upto(&mut s, &[3], last);
        s.propose_membership(members(&[1, 2, 3])).unwrap();
        assert_eq!(s.tracking_of(3), tracking);
        assert_eq!(s.match_index[&3], last);
    }

    #[test]
    fn a_node_that_is_not_tracked_can_never_be_credited() {
        let mut s = leader_of(1, 1, &[2, 3]);
        let last = s.log.last_index();
        assert_eq!(s.tracking_of(9), 0);
        assert!(s.tracking_of(2) != 0 && s.tracking_of(3) != 0);
        let out = s.handle_append_entries_response(9, 0, 1, 0, last, ok(last, 1));
        assert!(!out.commit_advanced && !out.retry_now);
        assert_eq!(s.replication_progress(9), None);
    }

    // ---- Phase 60: instances ----

    fn from_instance(mut resp: AppendEntriesResponse, instance: u64) -> AppendEntriesResponse {
        resp.instance = Some(instance);
        resp
    }

    /// Leader 1 (instance 11) of {1,2,3} that has recorded 22 and 33.
    fn leader_with_instances() -> RaftState {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.set_instance(Some(11));
        while s.commit_index < s.log.last_index() || s.membership.instances.len() < 3 {
            let last = s.log.last_index();
            for (p, i) in [(2, 22), (3, 33)] {
                s.append_answer(p, 1, 0, last, from_instance(ok(last, 1), i));
            }
        }
        s
    }

    fn vote(term: u64, instance: Option<u64>) -> RequestVoteResponse {
        RequestVoteResponse {
            instance,
            term,
            vote_granted: true,
        }
    }

    #[test]
    fn a_leader_records_each_voter_once_and_only_when_it_has_answered() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.set_instance(Some(11));
        // Node 3 is down.
        for _ in 0..5 {
            let last = s.log.last_index();
            s.append_answer(2, 1, 0, last, from_instance(ok(last, 1), 22));
        }
        assert_eq!(
            s.membership.instances,
            std::collections::BTreeMap::from([(1, 11), (2, 22)])
        );
        assert_eq!(s.commit_index, s.log.last_index());
        let settled = s.log.last_index();
        s.append_answer(2, 1, settled, 0, from_instance(ok(settled, 1), 22));
        assert_eq!(s.log.last_index(), settled, "nothing more to record");

        // It comes up: recorded too. An older node, with none, never is.
        s.append_answer(3, 1, 0, settled, ok(settled, 1));
        assert_eq!(s.log.last_index(), settled);
        s.append_answer(3, 1, 0, settled, from_instance(ok(settled, 1), 33));
        assert_eq!(s.membership.instances.get(&3), Some(&33));
    }

    #[test]
    fn another_instance_completes_no_majority_until_the_right_one_is_back() {
        let mut s = leader_with_instances();
        let i = s.append_as_leader(b"x".to_vec()).unwrap();
        s.append_answer(3, 1, 0, i, from_instance(ok(i, 1), 34));
        assert!(s.commit_index < i);
        assert_eq!(s.replaced(), vec![3]);
        assert!(!s.counts(3) && s.counts(2));
        // Nor does one that no longer says which it is.
        s.append_answer(3, 1, 0, i, ok(i, 1));
        assert!(s.commit_index < i);
        // By snapshot neither.
        let snapshot = |instance| InstallSnapshotResponse {
            instance: Some(instance),
            term: 1,
            success: true,
            match_index: i,
        };
        s.snapshot_answer(3, 1, i, snapshot(34));
        assert!(s.commit_index < i);
        assert_eq!(
            s.membership.instances.get(&3),
            Some(&33),
            "never overwritten"
        );
        // The right disk is found again.
        s.snapshot_answer(3, 1, i, snapshot(33));
        assert_eq!(s.commit_index, i);
        assert_eq!(s.replaced(), Vec::<u64>::new());
    }

    #[test]
    fn a_voter_that_changes_before_it_is_recorded_does_not_count_either() {
        let mut s = leader_of(1, 1, &[2, 3]);
        s.set_instance(Some(11));
        // Node 3 answers, but nothing has committed yet, so nothing is recorded.
        s.append_answer(3, 1, 0, 0, from_instance(rejected(1), 33));
        let last = s.log.last_index();
        for _ in 0..3 {
            s.append_answer(3, 1, 0, last, from_instance(ok(last, 1), 34));
        }
        assert_eq!(s.replaced(), vec![3]);
        assert!(s.commit_index < last);
        s.append_answer(2, 1, 0, last, from_instance(ok(last, 1), 22));
        assert_eq!(s.commit_index, last);
        assert_eq!(s.membership.instances.get(&3), None);
    }

    #[test]
    fn what_the_lost_node_had_confirmed_is_not_credited_to_the_new_one() {
        let mut s = leader_with_instances();
        assert!(s.match_index[&3] > 0);
        s.append_answer(3, 1, 0, 0, from_instance(rejected(1), 34));
        assert_eq!(s.match_index[&3], 0);
    }

    #[test]
    fn votes_of_another_instance_are_not_counted_and_it_gets_none() {
        let mut s = leader_with_instances();
        let commit = s.commit_index;
        s.step_down_if_stale(2);
        s.start_pre_vote();
        assert!(!s.record_pre_vote(vote(2, Some(34)), 3));
        assert!(!s.record_pre_vote(vote(2, None), 3));
        assert!(s.record_pre_vote(vote(2, Some(33)), 3));
        let term = s.become_candidate().term;
        assert!(!s.record_vote(vote(term, Some(34)), 3));
        assert!(s.record_vote(vote(term, Some(22)), 2));

        assert!(s.ignores_candidate(3, Some(34)) && s.ignores_candidate(3, None));
        assert!(!s.ignores_candidate(3, Some(33)));
        assert_eq!(s.start_pre_vote().instance, Some(11));
        assert_eq!(s.commit_index, commit);
    }

    #[test]
    fn a_node_that_finds_another_instance_recorded_for_itself_neither_votes_nor_stands() {
        let leader = leader_with_instances();
        let mut wiped = RaftState::new(3);
        wiped.set_instance(Some(34));
        wiped.set_bootstrap_membership(Membership::from_ids([1, 2, 3]).unwrap());
        assert!(wiped.can_campaign(), "it cannot know yet");
        let resp = wiped.handle_append_entries(AppendEntriesRequest {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: leader.log.entries_from(0),
            leader_commit: 0,
        });
        assert_eq!((resp.success, resp.instance), (true, Some(34)));
        assert!(!wiped.can_campaign() && wiped.lost_its_storage());
        assert!(wiped.ignores_candidate(2, Some(22)));
        assert_eq!(wiped.replaced(), vec![3]);
    }

    #[test]
    fn instances_survive_a_snapshot_sent_to_a_follower() {
        let mut s = leader_with_instances();
        s.take_newly_committed();
        s.compact(s.commit_index).unwrap();
        s.next_index.insert(3, 1);
        let mut req = s.build_install_snapshot(3, vec![1]).unwrap();
        // As it arrives: the configuration itself does not carry them.
        req.membership.as_mut().unwrap().instances.clear();
        let mut f = RaftState::new(3);
        f.handle_install_snapshot(&req);
        assert_eq!(f.membership(), s.membership());
        assert_eq!(f.membership().instances.len(), 3);
    }

    #[test]
    fn a_node_added_back_is_recorded_with_the_change_that_adds_it() {
        let mut s = leader_with_instances();
        let settle = |s: &mut RaftState| {
            while s.membership.is_joint() || s.commit_index < s.log.last_index() {
                let last = s.log.last_index();
                s.append_answer(2, 1, 0, last, from_instance(ok(last, 1), 22));
            }
        };
        s.append_answer(3, 1, 0, 0, from_instance(rejected(1), 34));
        s.propose_membership(members(&[1, 2])).unwrap();
        settle(&mut s);
        assert_eq!(s.membership.instances.get(&3), None);
        s.add_learner(3).unwrap();
        // Wiped once more while it catches up: nothing is lost by that.
        for i in [35, 36] {
            let last = s.log.last_index();
            s.append_answer(3, 1, 0, last, from_instance(ok(last, 1), i));
            assert!(s.counts(3));
        }
        s.propose_membership(members(&[1, 2, 3])).unwrap();
        assert!(s.membership.is_joint());
        assert_eq!(s.membership.instances.get(&3), Some(&36));
    }

    #[test]
    fn a_refusal_without_a_hint_backs_up_one_step_and_a_hint_never_moves_forward() {
        let mut s = leader_of(1, 1, &[2, 3]);
        for _ in 0..10 {
            s.append_as_leader(b"x".to_vec()).unwrap();
        }
        for (hint, expected) in [(None, 7), (Some(3), 4), (Some(7), 7), (Some(90), 7)] {
            s.next_index.insert(2, 8);
            let refused = AppendEntriesResponse {
                instance: None,
                term: 1,
                success: false,
                match_index: hint,
            };
            assert!(s.append_answer(2, 1, 7, 3, refused).retry_now);
            assert_eq!(s.next_index[&2], expected, "{hint:?}");
        }
    }

    #[test]
    fn a_learner_gets_the_log_but_never_counts_toward_a_quorum() {
        let mut s = settled_leader();
        assert!(matches!(
            RaftState::new(9).add_learner(4),
            Err(ConsensusError::NotLeader)
        ));
        assert!(s.add_learner(1).is_err(), "not itself");
        s.add_learner(2).unwrap();
        assert_eq!(s.peers(), vec![2, 3], "a voter is not also a learner");

        s.add_learner(4).unwrap();
        assert_eq!(s.peers(), vec![2, 3, 4]);
        assert_eq!(s.replication_progress(4), Some((s.log.last_index() + 1, 0)));
        let i = s.append_as_leader(b"w".to_vec()).unwrap();
        ack_upto(&mut s, &[4], i);
        assert!(
            s.commit_index < i,
            "a learner's copy does not commit anything"
        );
        assert_eq!(s.replication_progress(4).unwrap().1, i);
        ack_upto(&mut s, &[3], i);
        assert_eq!(s.commit_index, i);

        // Promoted by a change: it is a voter now, no longer a learner.
        let joint_at = s.propose_membership(members(&[1, 2, 3, 4])).unwrap();
        ack_upto(&mut s, &[2, 3, 4], joint_at + 1);
        assert_eq!(s.membership(), &Membership::from_ids([1, 2, 3, 4]).unwrap());
        assert_eq!(s.peers(), vec![2, 3, 4]);

        // Learners are leader-local and forgotten by a new term.
        s.add_learner(7).unwrap();
        s.remove_learner(7);
        assert!(!s.peers().contains(&7));
        s.add_learner(7).unwrap();
        s.become_candidate();
        assert!(!s.peers().contains(&7));
    }

    // ---- PreVote ----

    fn node_of(id: u64, voters: &[u64]) -> RaftState {
        let mut s = RaftState::new(id);
        s.set_bootstrap_membership(Membership::from_ids(voters.iter().copied()).unwrap());
        s
    }

    /// `node` with a log of one entry per term in `terms`.
    fn with_log(mut s: RaftState, terms: &[u64]) -> RaftState {
        for &t in terms {
            s.log.append_new(t, b"x".to_vec());
            s.current_term = s.current_term.max(t);
        }
        s
    }

    #[test]
    fn a_node_knows_its_leader_until_the_term_changes() {
        let beat = |term: u64, leader_id: u64, commit: u64| AppendEntriesRequest {
            term,
            leader_id,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: commit,
        };
        let mut f = RaftState::new(1);
        assert_eq!(f.leader_id(), None, "nobody is known at start");
        f.handle_append_entries(beat(3, 2, 0));
        assert_eq!(f.leader_id(), Some(2));
        // A stale leader does not replace the known one.
        f.handle_append_entries(beat(2, 3, 0));
        assert_eq!(f.leader_id(), Some(2));
        // A newer term: forgotten until the new leader is heard from, even
        // if the news of the term came from a vote request.
        f.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 4,
            candidate_id: 3,
            last_log_index: 0,
            last_log_term: 0,
            pre_vote: false,
        });
        assert_eq!(f.leader_id(), None);
        f.handle_append_entries(beat(4, 3, 0));
        assert_eq!(f.leader_id(), Some(3));
        // A PreVote changes nothing.
        f.handle_request_vote(RequestVoteRequest {
            instance: None,
            term: 5,
            candidate_id: 2,
            last_log_index: 9,
            last_log_term: 9,
            pre_vote: true,
        });
        assert_eq!(f.leader_id(), Some(3));
        // Standing for election forgets it; winning makes it this node.
        f.become_candidate();
        assert_eq!(f.leader_id(), None);
        let l = leader_of(7, 2, &[8, 9]);
        assert_eq!(l.leader_id(), Some(7));
    }

    #[test]
    fn a_pre_vote_changes_nothing_on_either_side_until_a_quorum_says_yes() {
        let mut c = node_of(1, &[1, 2, 3]);
        let req = c.start_pre_vote();
        assert!(req.pre_vote);
        assert_eq!(req.term, 1, "asks about the next term");
        assert_eq!(
            (c.current_term, c.voted_for, c.role),
            (0, None, Role::Follower)
        );
        assert!(!c.pre_vote_won(), "one of three is not a quorum");

        let mut v = node_of(2, &[1, 2, 3]);
        let resp = v.handle_request_vote(req.clone());
        assert!(resp.vote_granted);
        assert_eq!(resp.term, 0, "answered from the voter's own term");
        assert_eq!(
            (v.current_term, v.voted_for),
            (0, None),
            "the voter changed nothing"
        );

        assert!(c.record_pre_vote(resp, 2));
        assert_eq!(
            c.current_term, 0,
            "still no new term: the caller campaigns now"
        );
        let vote = c.become_candidate();
        assert!(!vote.pre_vote);
        assert_eq!(vote.term, 1);
        assert!(!c.pre_vote_won(), "becoming a candidate ends the round");
    }

    #[test]
    fn a_pre_vote_is_refused_with_a_live_leader_a_stale_log_or_an_old_term() {
        let v = with_log(node_of(2, &[1, 2, 3]), &[1, 2]);
        let mut c = with_log(node_of(1, &[1, 2, 3]), &[1, 2]);
        let req = c.start_pre_vote();
        assert!(v.handle_pre_vote(&req, false).vote_granted);
        assert!(!v.handle_pre_vote(&req, true).vote_granted, "a live leader");

        let mut behind = with_log(node_of(3, &[1, 2, 3]), &[1]);
        behind.current_term = 2;
        let stale = behind.start_pre_vote();
        assert!(
            !v.handle_pre_vote(&stale, false).vote_granted,
            "a log behind the voter's"
        );

        let mut ahead = v;
        ahead.current_term = 5;
        let resp = ahead.handle_pre_vote(&req, false);
        assert!(
            !resp.vote_granted,
            "the voter is already past the asked-for term"
        );
        assert_eq!(resp.term, 5);
        assert!(!c.record_pre_vote(resp, 2));
        assert_eq!(
            (c.current_term, c.role),
            (5, Role::Follower),
            "adopts the newer term"
        );
        assert!(!c.pre_vote_won(), "and the round is over");

        let mut leader = settled_leader();
        let probe = node_of(3, &[1, 2, 3]).start_pre_vote();
        let mut probe = probe;
        probe.term = leader.current_term + 1;
        probe.last_log_term = leader.current_term;
        probe.last_log_index = leader.log.last_index();
        assert!(
            !leader.handle_pre_vote(&probe, false).vote_granted,
            "a leader never grants"
        );
        // Even through the ordinary entry point a PreVote is not a vote.
        let term = leader.current_term;
        assert!(!leader.handle_request_vote(probe).vote_granted);
        assert_eq!((leader.role, leader.current_term), (Role::Leader, term));
    }

    #[test]
    fn hearing_from_a_leader_ends_a_pre_vote_round_and_late_answers_do_not_count() {
        let mut c = node_of(1, &[1, 2, 3]);
        c.start_pre_vote();
        c.handle_append_entries(AppendEntriesRequest {
            term: 0,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: 0,
        });
        let yes = RequestVoteResponse {
            instance: None,
            term: 0,
            vote_granted: true,
        };
        assert!(!c.record_pre_vote(yes.clone(), 3), "the round ended");

        // A joint configuration needs a quorum of both halves.
        let mut j = node_of(1, &[1, 2, 3]);
        j.membership = Membership::from_ids([1, 2, 3])
            .unwrap()
            .joint_to(members(&[1, 4, 5]))
            .unwrap();
        j.start_pre_vote();
        assert!(!j.record_pre_vote(yes.clone(), 2), "old half only");
        assert!(j.record_pre_vote(yes, 4), "both halves");
    }
}
