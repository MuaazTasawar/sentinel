//! PreVote on the deterministic simulator: a node that cannot win an election
//! (cut off, or behind) never raises its term, so it cannot depose a working
//! leader when it comes back. The same histories with PreVote switched off
//! show the disruption, which is what makes these tests able to fail.

use sentinel_sim::SimWorld;

const ELECTION_RANGE: (u64, u64) = (50, 100);
const HEARTBEAT_MS: u64 = 20;
const LATENCY_MS: u64 = 5;

fn advance(world: &mut SimWorld, ms: u64) {
    let target = world.now().advance(ms);
    world.run_until(target);
}

fn leader(world: &SimWorld) -> u64 {
    let leaders = world.current_leaders();
    assert_eq!(leaders.len(), 1, "expected one leader, got {leaders:?}");
    leaders[0]
}

/// Cuts one follower off for ten seconds (a hundred election timeouts), then
/// reconnects it. Returns (leader before, term before, leader after, term
/// after, the cut-off node's highest term while it was away).
fn cut_off_and_return(seed: u64, pre_vote: bool) -> (u64, u64, u64, u64, u64) {
    let mut w = SimWorld::new(
        &[1, 2, 3, 4, 5],
        seed,
        ELECTION_RANGE,
        HEARTBEAT_MS,
        LATENCY_MS,
    );
    w.pre_vote = pre_vote;
    advance(&mut w, 1_000);
    let l = leader(&w);
    w.propose_to_leader(b"before".to_vec()).unwrap();
    advance(&mut w, 500);
    let term = w.state_of(l).current_term;
    let cut = (1..=5).find(|&n| n != l).unwrap();
    for n in 1..=5 {
        if n != cut {
            w.network.partition(cut, n);
        }
    }
    let mut highest = 0;
    for _ in 0..100 {
        advance(&mut w, 100);
        highest = highest.max(w.state_of(cut).current_term);
    }
    w.network.heal_all();
    advance(&mut w, 3_000);
    w.check_all().unwrap();
    let l2 = leader(&w);
    w.propose_to_leader(b"after".to_vec()).unwrap();
    advance(&mut w, 1_000);
    w.check_all().unwrap();
    (l, term, l2, w.state_of(l2).current_term, highest)
}

#[test]
fn a_follower_cut_off_for_a_long_time_rejoins_without_an_election() {
    for seed in 0..20 {
        let (l, term, l2, term2, highest) = cut_off_and_return(seed, true);
        assert_eq!(
            highest, term,
            "seed {seed}: the cut-off node raised its term"
        );
        assert_eq!(
            (l2, term2),
            (l, term),
            "seed {seed}: the leader was deposed"
        );
    }
}

#[test]
fn without_prevote_the_same_history_costs_an_election() {
    // The control: the test above can fail. Without PreVote the cut-off node
    // runs up its term alone, and on its return the leader steps down.
    let mut disrupted = 0;
    for seed in 0..20 {
        let (_, term, _, term2, highest) = cut_off_and_return(seed, false);
        assert!(
            highest > term + 10,
            "seed {seed}: expected the term to run up"
        );
        if term2 > term {
            disrupted += 1;
        }
    }
    assert_eq!(disrupted, 20, "every run should have cost an election");
}
