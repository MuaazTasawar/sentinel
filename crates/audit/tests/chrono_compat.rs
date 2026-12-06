//! A log written by the chrono-based code (phase 29 and earlier) must keep
//! verifying, byte for byte. The fixtures were written by that code: 17
//! entries, three of them with real `now()` time stamps and the rest crafted to
//! cover every fraction width (none, 3, 6 and 9 digits), a leap day, the epoch
//! and the first day of year 1 and the last day of year 9999.

use sentinel_audit::{AuditChain, AuditEntry, Timestamp, parse_log};

const JSONL: &str = include_str!("fixtures/chrono-written.jsonl");
const EXPORT: &str = include_str!("fixtures/chrono-written-export.json");
const HASHED: &str = include_str!("fixtures/chrono-written.rfc3339.txt");
const TIP: &str = "36d07c6f67141a4ccc9d480ec374c8c3e738b3cca75831b4fce6bd8be542c465";

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_json_lines_log_still_verifies_and_ends_on_the_same_tip() {
    let parsed = parse_log(JSONL).unwrap();
    assert!(!parsed.torn_tail);
    assert_eq!(parsed.entries.len(), 17);
    let chain = AuditChain::from_entries(parsed.entries);
    chain.verify().unwrap();
    assert_eq!(hex(chain.tip_hash()), TIP);
}

#[test]
fn the_json_array_export_still_verifies_and_ends_on_the_same_tip() {
    let parsed = parse_log(EXPORT).unwrap();
    assert_eq!(parsed.entries.len(), 17);
    let chain = AuditChain::from_entries(parsed.entries);
    chain.verify().unwrap();
    assert_eq!(hex(chain.tip_hash()), TIP);
}

#[test]
fn every_time_stamp_is_hashed_as_the_same_text() {
    let entries = parse_log(JSONL).unwrap().entries;
    let expected: Vec<&str> = HASHED.lines().collect();
    assert_eq!(entries.len(), expected.len());
    for (entry, want) in entries.iter().zip(expected) {
        assert_eq!(entry.timestamp.to_rfc3339(), want, "entry {}", entry.index);
    }
}

#[test]
fn writing_an_entry_back_gives_the_identical_line() {
    for line in JSONL.lines() {
        let entry: AuditEntry = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_string(&entry).unwrap(), line);
    }
}

#[test]
fn control_one_nanosecond_of_difference_breaks_verification() {
    let mut entries = parse_log(JSONL).unwrap().entries;
    let t = entries[5].timestamp;
    entries[5].timestamp =
        Timestamp::from_unix_timestamp_nanos(t.unix_timestamp_nanos() + 1).unwrap();
    let err = AuditChain::from_entries(entries).verify().unwrap_err();
    assert!(
        matches!(err, sentinel_audit::AuditError::HashMismatch { index: 5 }),
        "{err:?}"
    );
}
