//! Membership changes (joint consensus) on the deterministic simulator.
//!
//! Nodes are added and removed while the cluster keeps taking writes, and
//! while nodes crash, the network partitions and messages are lost. After
//! every step the simulator checks Raft's safety properties; in particular
//! election safety (never two leaders in one term), which is exactly what a
//! wrong membership change breaks.

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use sentinel_consensus::Role;
use sentinel_sim::SimWorld;

const ELECTION_RANGE: (u64, u64) = (50, 100);
const HEARTBEAT_MS: u64 = 20;
const LATENCY_MS: u64 = 5;

fn cmd(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn advance(world: &mut SimWorld, ms: u64) {
    let target = world.now().advance(ms);
    world.run_until(target);
}

fn settle(world: &mut SimWorld) {
    advance(world, 8_000);
}

fn leader(world: &SimWorld) -> u64 {
    let leaders = world.current_leaders();
    assert_eq!(leaders.len(), 1, "expected one leader, got {leaders:?}");
    leaders[0]
}

/// The voters of the configuration the leader has committed.
fn voters(world: &SimWorld) -> Vec<u64> {
    let state = world.state_of(leader(world));
    assert!(
        !state.membership().is_joint(),
        "a change is still under way"
    );
    assert!(state.commit_index >= state.membership_index());
    state.membership().voters.iter().map(|m| m.id).collect()
}

/// Moves the cluster to `target` and waits for it to finish.
fn change(world: &mut SimWorld, target: &[u64]) {
    world
        .change_membership_via_leader(target)
        .unwrap_or_else(|e| panic!("change to {target:?} refused: {e}"));
    advance(world, 1_000);
    world.check_all().unwrap();
    assert_eq!(voters(world), target);
}

fn assert_converged(world: &SimWorld, nodes: &[u64]) {
    let committed = world.committed_commands();
    for &n in nodes {
        assert_eq!(
            world.applied_commands(n),
            committed,
            "node {n} did not converge on the committed history"
        );
    }
}

#[test]
fn the_whole_cluster_is_replaced_one_change_at_a_time_without_losing_a_write() {
    let mut w = SimWorld::new(&[1, 2, 3], 11, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    advance(&mut w, 500);
    w.propose_to_leader(cmd("a")).unwrap();
    advance(&mut w, 200);

    w.add_node(4);
    w.add_node(5);
    advance(&mut w, 500);
    assert_ne!(w.state_of(4).role, Role::Candidate, "a joining node waits");
    change(&mut w, &[1, 2, 3, 4, 5]);
    w.propose_to_leader(cmd("b")).unwrap();
    advance(&mut w, 300);

    // Remove the three original nodes, leader included.
    change(&mut w, &[4, 5]);
    w.add_node(6);
    change(&mut w, &[4, 5, 6]);
    w.propose_to_leader(cmd("c")).unwrap();
    settle(&mut w);
    w.check_all().unwrap();

    assert!([4, 5, 6].contains(&leader(&w)));
    assert_eq!(w.committed_commands(), vec![cmd("a"), cmd("b"), cmd("c")]);
    assert_converged(&w, &[4, 5, 6]);
    for old in [1, 2, 3] {
        assert!(
            !w.state_of(old).can_campaign(),
            "node {old} knows it was removed"
        );
    }
}

#[test]
fn a_leader_crash_in_the_middle_of_a_change_is_finished_by_the_next_leader() {
    let mut w = SimWorld::new(&[1, 2, 3], 5, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    advance(&mut w, 500);
    w.propose_to_leader(cmd("x")).unwrap();
    advance(&mut w, 200);
    w.add_node(4);
    w.add_node(5);
    let old = leader(&w);
    w.change_membership(old, &[1, 2, 3, 4, 5]).unwrap();
    // Long enough for the joint entry to reach the others, not for the
    // leader to finish the change.
    advance(&mut w, 8);
    w.crash(old);
    settle(&mut w);
    w.check_all().unwrap();
    w.restart(old);
    settle(&mut w);
    w.check_all().unwrap();

    // Either the joint entry survived and the new leader finished the change,
    // or it was lost and the old configuration still holds; never halfway.
    let now = voters(&w);
    assert!(
        now == vec![1, 2, 3, 4, 5] || now == vec![1, 2, 3],
        "unexpected configuration {now:?}"
    );
    w.propose_to_leader(cmd("y")).unwrap();
    settle(&mut w);
    assert_converged(&w, &now);
}

#[test]
fn a_removed_node_cut_off_before_it_learns_of_it_cannot_keep_disrupting_the_cluster() {
    let mut w = SimWorld::new(&[1, 2, 3, 4], 21, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    advance(&mut w, 500);
    let l = leader(&w);
    let victim = [1, 2, 3, 4].into_iter().find(|&n| n != l).unwrap();
    let rest: Vec<u64> = [1, 2, 3, 4].into_iter().filter(|&n| n != victim).collect();
    for &n in &rest {
        w.network.partition(victim, n);
    }
    // Still a majority of the old voters and of the new ones without it.
    change(&mut w, &rest);
    advance(&mut w, 2_000);
    w.propose_to_leader(cmd("while-cut-off")).unwrap();

    // It comes back still believing it is a voter. With PreVote (phase 44)
    // it never raised its term while it was alone, so it costs the cluster
    // nothing: the leader and its term stay the same. The voters ignore its
    // requests, and it is never counted in a quorum.
    let l1 = leader(&w);
    let term_before = w.state_of(l1).current_term;
    assert_eq!(
        w.state_of(victim).current_term,
        w.state_of(victim).current_term.min(term_before),
        "the removed node must not have run up its term"
    );
    w.network.heal_all();
    settle(&mut w);
    w.check_all().unwrap();
    let l2 = leader(&w);
    assert!(rest.contains(&l2), "the leader must be a member, got {l2}");
    assert_eq!(l2, l1, "the returning node must not cause an election");
    let term = w.state_of(l2).current_term;
    assert_eq!(term, term_before, "no election at all");
    advance(&mut w, 5_000);
    w.check_all().unwrap();
    assert_eq!(leader(&w), l2, "the cluster must stay settled");
    assert_eq!(w.state_of(l2).current_term, term, "no further elections");
    w.propose_to_leader(cmd("after")).unwrap();
    settle(&mut w);
    assert_converged(&w, &rest);
}

/// Advances one millisecond at a time and checks after each.
fn advance_checked(w: &mut SimWorld, ms: u64, seed: u64) {
    for _ in 0..ms {
        advance(w, 1);
        w.check_all().unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

/// Removes a node and, the moment the removal has committed, replaces it with
/// an empty one under the same id: answers of the old one are often still on
/// their way. Returns how many nodes were replaced.
fn replace_run(seed: u64) -> u32 {
    let ids = [1u64, 2, 3, 4];
    let mut w = SimWorld::new(&ids, seed, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    let mut rng = StdRng::seed_from_u64(seed ^ 0x5EED);
    advance(&mut w, 500);
    w.network.loss_percent = [0, 10][rng.gen_range(0..2)];
    w.network.duplicate_percent = [0, 25][rng.gen_range(0..2)];
    let mut replaced = 0;
    for round in 0..8 {
        for i in 0..rng.gen_range(0..4) {
            w.propose_to_leader(cmd(&format!("s{seed}-{round}-{i}")));
        }
        let Some(&l) = w.current_leaders().first() else {
            advance_checked(&mut w, 200, seed);
            continue;
        };
        if rng.gen_bool(0.3) {
            // The empty node will need a snapshot.
            let _ = w.snapshot(l, 0);
        }
        let out = *ids.iter().filter(|&&n| n != l).collect::<Vec<_>>()[rng.gen_range(0..3)];
        let rest: Vec<u64> = ids.into_iter().filter(|&n| n != out).collect();
        if w.change_membership(l, &rest).is_err() {
            advance_checked(&mut w, 200, seed);
            continue;
        }
        for _ in 0..400 {
            advance_checked(&mut w, 1, seed);
            let state = w.state_of(l);
            if state.role != Role::Leader {
                break;
            }
            if state.membership().is_joint() || state.commit_index < state.membership_index() {
                continue;
            }
            w.replace_node(out);
            // Through a learner, as the node does it, or straight away.
            if rng.gen_bool(0.5) {
                w.state_mut_for_tests(l).add_learner(out).unwrap();
                advance_checked(&mut w, 60, seed);
            }
            let _ = w.change_membership(l, &ids);
            replaced += 1;
            break;
        }
        advance_checked(&mut w, 300, seed);
    }

    w.network.loss_percent = 0;
    w.network.duplicate_percent = 0;
    settle(&mut w);
    // An election may have interrupted the last change: finish it.
    if voters(&w) != ids {
        change(&mut w, &ids);
    }
    w.propose_to_leader(cmd("last")).unwrap();
    settle(&mut w);
    w.check_all().unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    assert_converged(&w, &ids);
    replaced
}

#[test]
fn a_node_replaced_the_moment_it_is_removed_is_never_mistaken_for_the_old_one() {
    let replaced: u32 = (0..150).map(replace_run).sum();
    assert!(replaced > 600, "only {replaced} nodes were replaced");
}

/// Whether every node knows which instance of every voter counts.
fn instances_known(w: &SimWorld, ids: &[u64]) -> bool {
    ids.iter().all(|&n| {
        let known = &w.state_of(n).membership().instances;
        ids.iter().all(|v| known.contains_key(v))
    })
}

/// Three nodes where C is committed on the leader and one other node:
///
/// ```text
/// leader: [A, B, C]    behind: [A, B]    holder: [A, B, C]
/// ```
fn c_is_on_two_of_three(seed: u64) -> (SimWorld, u64, u64, u64) {
    let mut w = SimWorld::new(&[1, 2, 3], seed, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    advance(&mut w, 500);
    w.propose_to_leader(cmd("A")).unwrap();
    w.propose_to_leader(cmd("B")).unwrap();
    advance(&mut w, 300);
    assert!(instances_known(&w, &[1, 2, 3]));
    let l = leader(&w);
    let others: Vec<u64> = [1, 2, 3].into_iter().filter(|&n| n != l).collect();
    let (behind, holder) = (others[0], others[1]);
    w.network.partition(l, behind);
    w.network.partition(holder, behind);
    w.propose(l, cmd("C")).unwrap();
    advance(&mut w, 60);
    assert_eq!(w.committed_commands().last(), Some(&cmd("C")));
    assert_ne!(w.applied_commands(behind).last(), Some(&cmd("C")));
    (w, l, behind, holder)
}

/// Without instances, the wiped node votes for the one that lacks C, and C is
/// gone. (It was, in every one of these runs, before they existed.)
#[test]
fn a_voter_wiped_in_place_cannot_help_elect_a_leader_that_lacks_a_committed_write() {
    for seed in 0..100 {
        let (mut w, l, behind, holder) = c_is_on_two_of_three(seed);
        w.wipe_node(holder);
        // Sometimes the old leader gets to send it part of the log first.
        advance_checked(&mut w, seed % 50, seed);
        w.crash(l);
        w.network.heal_all();
        settle(&mut w);
        w.check_all().unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert_eq!(w.current_leaders(), Vec::<u64>::new(), "seed {seed}");

        // C comes back with the node that has it, and the way out is to
        // remove the wiped node and add it again.
        w.restart(l);
        settle(&mut w);
        let now = leader(&w);
        assert_eq!(w.state_of(now).replaced(), vec![holder], "seed {seed}");
        let mut rest = vec![l, behind];
        rest.sort();
        change(&mut w, &rest);
        w.replace_node(holder);
        change(&mut w, &[1, 2, 3]);
        w.propose_to_leader(cmd("D")).unwrap();
        settle(&mut w);
        assert_converged(&w, &[1, 2, 3]);
        assert_eq!(w.state_of(leader(&w)).replaced(), Vec::<u64>::new());
        assert!(instances_known(&w, &[1, 2, 3]));
        // And it is a full voter: another node can now be missing.
        w.crash(behind);
        w.propose_to_leader(cmd("E")).unwrap();
        settle(&mut w);
        assert_converged(&w, &[l, holder]);
    }
}

#[test]
fn a_wiped_node_is_sent_the_log_but_completes_no_majority() {
    let mut w = SimWorld::new(&[1, 2, 3], 3, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    advance(&mut w, 500);
    w.propose_to_leader(cmd("before")).unwrap();
    advance(&mut w, 300);
    let l = leader(&w);
    let others: Vec<u64> = [1, 2, 3].into_iter().filter(|&n| n != l).collect();
    w.wipe_node(others[0]);
    settle(&mut w);
    assert_eq!(leader(&w), l, "it disturbs nobody");
    assert_eq!(w.applied_commands(others[0]), vec![cmd("before")]);
    assert_eq!(w.state_of(others[0]).replaced(), vec![others[0]]);

    w.crash(others[1]);
    w.propose_to_leader(cmd("alone")).unwrap();
    settle(&mut w);
    assert_eq!(w.committed_commands(), vec![cmd("before")]);
    w.restart(others[1]);
    settle(&mut w);
    assert_eq!(w.committed_commands(), vec![cmd("before"), cmd("alone")]);
    w.check_all().unwrap();
}

/// Random faults around a node that is wiped in place again and again, and
/// now and then replaced properly. Returns how often it was wiped.
fn wipe_run(seed: u64) -> u32 {
    let ids = [1u64, 2, 3, 4, 5];
    let mut w = SimWorld::new(&ids, seed, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    let mut rng = StdRng::seed_from_u64(seed ^ 0x71FE);
    advance(&mut w, 800);
    assert!(instances_known(&w, &ids), "seed {seed}");
    let victim = rng.gen_range(1..=5);
    let mut wipes = 0;
    for step in 0..80 {
        match rng.gen_range(0..12) {
            0..=3 => {
                w.propose_to_leader(cmd(&format!("s{seed}-{step}")));
            }
            4 | 5 => {
                let (a, b) = (rng.gen_range(1..=5), rng.gen_range(1..=5));
                if a != b {
                    w.network.partition(a, b);
                }
            }
            6 => w.network.heal_all(),
            7 => w.crash(rng.gen_range(1..=5)),
            8 => {
                let n = rng.gen_range(1..=5);
                w.restart(n);
            }
            9 => {
                if let Some(&l) = w.current_leaders().first() {
                    let _ = w.snapshot(l, rng.gen_range(0..3));
                }
            }
            _ => {
                w.wipe_node(victim);
                wipes += 1;
            }
        }
        advance_checked(&mut w, rng.gen_range(5..90), seed);
    }
    w.network.heal_all();
    for n in ids {
        w.restart(n);
    }
    settle(&mut w);
    let rest: Vec<u64> = ids.into_iter().filter(|&n| n != victim).collect();
    if wipes > 0 {
        assert_eq!(w.state_of(leader(&w)).replaced(), vec![victim]);
        change(&mut w, &rest);
        w.replace_node(victim);
        change(&mut w, &ids);
    }
    w.propose_to_leader(cmd("last")).unwrap();
    settle(&mut w);
    w.check_all().unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    assert_converged(&w, &ids);
    wipes
}

#[test]
fn a_node_wiped_again_and_again_never_costs_a_committed_write() {
    let wipes: u32 = (0..150).map(wipe_run).sum();
    assert!(wipes > 1_000, "only {wipes} wipes");
}

/// One random history: writes, partitions, loss, crashes, and membership
/// changes that add fresh nodes and remove existing ones (the leader too).
/// Returns how many changes were started.
fn random_run(seed: u64) -> u32 {
    let mut w = SimWorld::new(&[1, 2, 3], seed, ELECTION_RANGE, HEARTBEAT_MS, LATENCY_MS);
    let mut rng = StdRng::seed_from_u64(seed ^ 0x4E4B_u64);
    let mut next_id = 4u64;
    let mut counter = 0u32;
    let mut changes = 0u32;
    for step in 0..120 {
        let nodes = w.node_ids();
        match rng.gen_range(0..14) {
            0..=3 => {
                w.propose_to_leader(cmd(&format!("s{seed}-{counter}")));
                counter += 1;
            }
            4 => {
                let (a, b) = (
                    *nodes.choose(&mut rng).unwrap(),
                    *nodes.choose(&mut rng).unwrap(),
                );
                if a != b {
                    w.network.partition(a, b);
                }
            }
            5 => w.network.heal_all(),
            6 => w.crash(*nodes.choose(&mut rng).unwrap()),
            7 | 8 => w.restart(*nodes.choose(&mut rng).unwrap()),
            9 => {
                w.network.loss_percent = [0, 10, 30][rng.gen_range(0..3)];
                w.network.duplicate_percent = [0, 15][rng.gen_range(0..2)];
            }
            10..=12 => {
                // Change the configuration of whichever leader there is.
                let Some(&l) = w.current_leaders().first() else {
                    continue;
                };
                let mut target: Vec<u64> = w
                    .state_of(l)
                    .membership()
                    .voters
                    .iter()
                    .map(|m| m.id)
                    .collect();
                if target.len() <= 2 || (target.len() < 5 && rng.gen_bool(0.5)) {
                    w.add_node(next_id);
                    target.push(next_id);
                    next_id += 1;
                } else {
                    let out = rng.gen_range(0..target.len());
                    target.remove(out);
                }
                if w.change_membership(l, &target).is_ok() {
                    changes += 1;
                }
            }
            _ => {}
        }
        advance(&mut w, rng.gen_range(10..140));
        w.check_all()
            .unwrap_or_else(|e| panic!("seed {seed}, step {step}: {e}"));
    }

    // Faults stop.
    w.network.heal_all();
    w.network.loss_percent = 0;
    w.network.duplicate_percent = 0;
    for n in w.node_ids() {
        w.restart(n);
    }
    settle(&mut w);
    w.check_all()
        .unwrap_or_else(|e| panic!("seed {seed}, after recovery: {e}"));

    // Liveness: the cluster finished any change and commits a new write.
    let probe = cmd(&format!("probe-{seed}"));
    w.propose_to_leader(probe.clone())
        .unwrap_or_else(|| panic!("seed {seed}: no leader after recovery"));
    settle(&mut w);
    w.check_all()
        .unwrap_or_else(|e| panic!("seed {seed}, after probe: {e}"));
    assert!(
        w.committed_commands().contains(&probe),
        "seed {seed}: a healthy cluster must commit a new write"
    );
    let final_voters = voters(&w);
    assert_converged(&w, &final_voters);
    assert!(instances_known(&w, &final_voters), "seed {seed}");
    let expected = w.state_of(leader(&w)).membership().clone();
    for &n in &final_voters {
        assert_eq!(
            w.state_of(n).membership(),
            &expected,
            "seed {seed}: node {n} disagrees on the configuration"
        );
    }
    changes
}

#[test]
fn a_hundred_random_histories_with_membership_changes_never_violate_safety() {
    let started: u32 = (0..100).map(random_run).sum();
    assert!(
        started >= 200,
        "the histories must actually exercise membership changes (started {started})"
    );
}
