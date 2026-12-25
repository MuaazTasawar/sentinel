//! Cluster membership and joint consensus (Raft paper, section 6).
//!
//! A cluster changes its set of voters in two steps, each one an entry in the
//! replicated log:
//!
//! 1. the leader appends a **joint** configuration `C_old,new`. From the moment
//!    a node has that entry in its log (committed or not) it uses it: an
//!    election or a commit then needs a majority of `C_old` **and** a majority
//!    of `C_new`, so neither group can decide alone;
//! 2. once `C_old,new` is committed, the leader appends `C_new` on its own.
//!    When `C_new` commits, the change is done; a leader that is not in
//!    `C_new` steps down, and nodes left out of it stop standing for election.
//!
//! A configuration entry is an ordinary log entry whose command starts with
//! [`CONFIG_MAGIC`]. The leader refuses application commands that start with
//! it, so an application can never forge one, and the apply loop never hands
//! one to the state machine. Using the command bytes (rather than a new field
//! on [`LogEntry`](crate::LogEntry)) keeps the write-ahead log format unchanged.
//!
//! Each member carries an `addr`, opaque to Raft, that a transport can use to
//! reach a node it was not configured with.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Prefix of every configuration command. Starts with `0xFF`, which no
/// application command of this project starts with, and is refused by
/// [`RaftState::append_as_leader`](crate::RaftState::append_as_leader) anyway.
pub const CONFIG_MAGIC: &[u8] = b"\xFFsentinel-raft-membership\x00";

/// Marks the instances that follow a configuration in its log command. A node
/// that predates them ignores whatever follows the configuration.
const INSTANCES_TAG: &[u8] = b"INS1";

/// Most voters a configuration may name.
pub const MAX_VOTERS: usize = 64;

/// One voting member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: u64,
    /// How to reach this node (for example `https://10.0.0.4:8443`). Empty
    /// means "the transport already knows". Raft never interprets it.
    pub addr: String,
}

impl Member {
    pub fn new(id: u64, addr: impl Into<String>) -> Self {
        Self {
            id,
            addr: addr.into(),
        }
    }
}

/// The voters of a cluster, and while a change is under way, the voters it
/// is changing from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    /// `C_new` during a change; the whole configuration otherwise. Sorted by
    /// id, ids unique.
    pub voters: Vec<Member>,
    /// `C_old` while the joint configuration is in force; `None` otherwise.
    pub joint_old: Option<Vec<Member>>,
    /// Which instance of a voter counts, by node id: the one that was running
    /// when it was recorded. A node that lost its disk comes back as another
    /// instance, and neither its votes nor its acknowledgements count until
    /// it is removed and added back. A voter without an entry is not checked.
    /// Not part of the plain encoding: see [`encode`](Self::encode).
    #[serde(skip)]
    pub instances: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    #[error("a configuration needs at least one voter")]
    Empty,
    #[error("a configuration may name at most {MAX_VOTERS} voters")]
    TooMany,
    #[error("node id 0 is reserved")]
    ZeroId,
    #[error("node {0} is listed twice")]
    Duplicate(u64),
    #[error("not a configuration entry, or a damaged one")]
    Malformed,
}

fn check_voters(voters: &mut [Member]) -> Result<(), MembershipError> {
    if voters.is_empty() {
        return Err(MembershipError::Empty);
    }
    if voters.len() > MAX_VOTERS {
        return Err(MembershipError::TooMany);
    }
    voters.sort_by_key(|m| m.id);
    for pair in voters.windows(2) {
        if pair[0].id == pair[1].id {
            return Err(MembershipError::Duplicate(pair[0].id));
        }
    }
    if voters[0].id == 0 {
        return Err(MembershipError::ZeroId);
    }
    Ok(())
}

/// Whether more than half of `group` satisfies `acked`.
fn majority(group: &[Member], acked: &impl Fn(u64) -> bool) -> bool {
    let yes = group.iter().filter(|m| acked(m.id)).count();
    yes * 2 > group.len()
}

impl Membership {
    /// A settled (non-joint) configuration.
    pub fn new(mut voters: Vec<Member>) -> Result<Self, MembershipError> {
        check_voters(&mut voters)?;
        Ok(Self {
            voters,
            joint_old: None,
            instances: BTreeMap::new(),
        })
    }

    /// The configuration of a cluster that was started from a fixed peer
    /// list, before any change: every node, with no address.
    pub fn from_ids(ids: impl IntoIterator<Item = u64>) -> Result<Self, MembershipError> {
        Self::new(ids.into_iter().map(|id| Member::new(id, "")).collect())
    }

    /// The joint configuration that moves from `self` (which must be
    /// settled) to `new_voters`.
    pub fn joint_to(&self, mut new_voters: Vec<Member>) -> Result<Self, MembershipError> {
        check_voters(&mut new_voters)?;
        Ok(Self {
            voters: new_voters,
            joint_old: Some(self.voters.clone()),
            instances: self.instances.clone(),
        })
    }

    /// The settled configuration a joint one ends in.
    pub fn settled(&self) -> Self {
        Self {
            voters: self.voters.clone(),
            joint_old: None,
            instances: self
                .instances
                .iter()
                .filter(|(id, _)| self.voters.iter().any(|m| m.id == **id))
                .map(|(&id, &i)| (id, i))
                .collect(),
        }
    }

    /// Whether `instance` is what this configuration expects of node `id`:
    /// the one recorded for it, or anything if none is.
    pub fn admits(&self, id: u64, instance: Option<u64>) -> bool {
        self.instances
            .get(&id)
            .is_none_or(|&recorded| instance == Some(recorded))
    }

    pub fn is_joint(&self) -> bool {
        self.joint_old.is_some()
    }

    /// Whether `id` votes (in `C_new` or, during a change, in `C_old`).
    pub fn is_voter(&self, id: u64) -> bool {
        self.voters.iter().any(|m| m.id == id)
            || self
                .joint_old
                .as_ref()
                .is_some_and(|old| old.iter().any(|m| m.id == id))
    }

    /// Every node that votes in either half, in id order.
    pub fn all_ids(&self) -> BTreeSet<u64> {
        let mut ids: BTreeSet<u64> = self.voters.iter().map(|m| m.id).collect();
        if let Some(old) = &self.joint_old {
            ids.extend(old.iter().map(|m| m.id));
        }
        ids
    }

    /// Every member of either half, with its address (the `C_new` entry wins
    /// for a node in both).
    pub fn all_members(&self) -> Vec<Member> {
        let mut out = self.voters.clone();
        if let Some(old) = &self.joint_old {
            for m in old {
                if !out.iter().any(|n| n.id == m.id) {
                    out.push(m.clone());
                }
            }
        }
        out.sort_by_key(|m| m.id);
        out
    }

    /// Whether the nodes for which `acked` holds are enough to decide: a
    /// majority of the voters, and during a change also a majority of the
    /// old voters.
    pub fn has_quorum(&self, acked: impl Fn(u64) -> bool) -> bool {
        majority(&self.voters, &acked)
            && self
                .joint_old
                .as_ref()
                .is_none_or(|old| majority(old, &acked))
    }

    /// The log command that carries this configuration. Recorded instances
    /// follow it; without any, the command is what it was before they existed.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = CONFIG_MAGIC.to_vec();
        out.extend(sentinel_codec::serialize(self).expect("a membership always serializes"));
        if !self.instances.is_empty() {
            out.extend(INSTANCES_TAG);
            out.extend(
                sentinel_codec::serialize(&self.instances).expect("instances always serialize"),
            );
        }
        out
    }

    /// Reads a configuration back from a log command. Checked as strictly
    /// as one made with [`Membership::new`].
    pub fn decode(command: &[u8]) -> Result<Self, MembershipError> {
        let body = command
            .strip_prefix(CONFIG_MAGIC)
            .ok_or(MembershipError::Malformed)?;
        let mut m: Membership =
            sentinel_codec::deserialize(body).map_err(|_| MembershipError::Malformed)?;
        let plain = sentinel_codec::serialize(&m).map_err(|_| MembershipError::Malformed)?;
        if let Some(instances) = body
            .get(plain.len()..)
            .and_then(|rest| rest.strip_prefix(INSTANCES_TAG))
        {
            m.instances =
                sentinel_codec::deserialize(instances).map_err(|_| MembershipError::Malformed)?;
        }
        check_voters(&mut m.voters)?;
        if let Some(old) = m.joint_old.as_mut() {
            check_voters(old)?;
        }
        Ok(m)
    }
}

/// Whether a log command is a configuration entry.
pub fn is_config_command(command: &[u8]) -> bool {
    command.starts_with(CONFIG_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(m: &Membership) -> Vec<u64> {
        m.all_ids().into_iter().collect()
    }

    #[test]
    fn voters_are_checked_and_sorted() {
        let m = Membership::from_ids([3, 1, 2]).unwrap();
        assert_eq!(
            m.voters.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(Membership::from_ids([]), Err(MembershipError::Empty));
        assert_eq!(
            Membership::from_ids([1, 2, 1]),
            Err(MembershipError::Duplicate(1))
        );
        assert_eq!(Membership::from_ids([0, 1]), Err(MembershipError::ZeroId));
        assert_eq!(
            Membership::from_ids(1..=(MAX_VOTERS as u64 + 1)),
            Err(MembershipError::TooMany)
        );
    }

    #[test]
    fn a_settled_configuration_needs_a_plain_majority() {
        let m = Membership::from_ids([1, 2, 3]).unwrap();
        assert!(m.has_quorum(|id| id <= 2));
        assert!(!m.has_quorum(|id| id == 1));
        let four = Membership::from_ids([1, 2, 3, 4]).unwrap();
        assert!(!four.has_quorum(|id| id <= 2), "2 of 4 is not a majority");
        assert!(four.has_quorum(|id| id <= 3));
    }

    #[test]
    fn a_joint_configuration_needs_a_majority_of_both_halves() {
        let old = Membership::from_ids([1, 2, 3]).unwrap();
        let joint = old
            .joint_to(vec![
                Member::new(3, ""),
                Member::new(4, ""),
                Member::new(5, ""),
            ])
            .unwrap();
        assert!(joint.is_joint());
        assert_eq!(ids(&joint), vec![1, 2, 3, 4, 5]);
        // A majority of the old voters alone is not enough...
        assert!(!joint.has_quorum(|id| [1, 2].contains(&id)));
        // ...nor of the new ones alone...
        assert!(!joint.has_quorum(|id| [4, 5].contains(&id)));
        // ...but both together are, and node 3 counts in both.
        assert!(joint.has_quorum(|id| [2, 3, 4].contains(&id)));
        assert!(joint.is_voter(1) && joint.is_voter(5) && !joint.is_voter(6));
        let settled = joint.settled();
        assert!(!settled.is_joint() && !settled.is_voter(1));
    }

    #[test]
    fn configurations_round_trip_through_a_log_command_and_garbage_is_refused() {
        let joint = Membership::from_ids([1, 2, 3])
            .unwrap()
            .joint_to(vec![Member::new(4, "https://n4:8443"), Member::new(2, "")])
            .unwrap();
        let cmd = joint.encode();
        assert!(is_config_command(&cmd));
        assert_eq!(Membership::decode(&cmd).unwrap(), joint);
        assert!(!is_config_command(b"ordinary command"));
        assert_eq!(
            Membership::decode(b"ordinary"),
            Err(MembershipError::Malformed)
        );
        let mut truncated = cmd.clone();
        truncated.truncate(cmd.len() - 3);
        assert_eq!(
            Membership::decode(&truncated),
            Err(MembershipError::Malformed)
        );
        // A well-formed encoding of an invalid configuration is refused too.
        let bad = Membership {
            voters: vec![Member::new(1, ""), Member::new(1, "")],
            joint_old: None,
            instances: BTreeMap::new(),
        };
        assert_eq!(
            Membership::decode(&bad.encode()),
            Err(MembershipError::Duplicate(1))
        );
    }

    #[test]
    fn instances_travel_behind_a_configuration_that_older_nodes_still_read() {
        /// What v0.2.2 decodes a configuration entry into.
        #[derive(Deserialize)]
        struct Older {
            voters: Vec<Member>,
            joint_old: Option<Vec<Member>>,
        }
        let plain = Membership::from_ids([1, 2, 3]).unwrap();
        let mut m = plain.clone();
        m.instances = BTreeMap::from([(1, u64::MAX), (3, 7)]);
        let cmd = m.encode();
        assert_eq!(Membership::decode(&cmd).unwrap(), m);
        assert!(cmd.starts_with(&plain.encode()), "the old encoding first");

        let old: Older = sentinel_codec::deserialize(&cmd[CONFIG_MAGIC.len()..]).unwrap();
        assert_eq!((old.voters, old.joint_old), (plain.voters.clone(), None));
        // And the other way: no instances in an older node's entry.
        assert_eq!(Membership::decode(&plain.encode()).unwrap(), plain);

        // Cut short, they are damage, not "none recorded".
        assert_eq!(
            Membership::decode(&cmd[..cmd.len() - 1]),
            Err(MembershipError::Malformed)
        );
    }

    #[test]
    fn a_change_keeps_the_instances_of_those_who_stay() {
        let mut m = Membership::from_ids([1, 2, 3]).unwrap();
        m.instances = BTreeMap::from([(1, 11), (2, 22), (3, 33)]);
        assert!(m.admits(1, Some(11)) && !m.admits(1, Some(12)) && !m.admits(1, None));
        let joint = m
            .joint_to(vec![Member::new(1, ""), Member::new(2, "")])
            .unwrap();
        assert!(!joint.admits(3, Some(34)), "still a voter of the old half");
        let settled = joint.settled();
        assert_eq!(settled.instances, BTreeMap::from([(1, 11), (2, 22)]));
        assert!(settled.admits(3, None), "nothing is recorded for it now");
    }

    #[test]
    fn all_members_prefers_the_new_address() {
        let joint = Membership::new(vec![Member::new(1, "old"), Member::new(2, "")])
            .unwrap()
            .joint_to(vec![Member::new(1, "new"), Member::new(3, "x")])
            .unwrap();
        let all = joint.all_members();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0], Member::new(1, "new"));
    }
}
