use super::lru::BoundedLru;
#[cfg(windows)]
use super::lru::normalize_cache_path;
use super::*;
use std::path::Path;

#[test]
fn latest_evicts_least_recently_active_owner_over_64() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-owner-evict.txt");
    for i in 0..SnapshotCache::MAX_OWNERS {
        let owner = format!("owner-{i}");
        let sha = format!("{i:064x}");
        cache.insert_canonical(&owner, path, &sha, b"hello".to_vec());
    }
    // Touch owner-0 via read so owner-1 becomes the least recently active.
    assert!(cache.latest_sha256_canonical("owner-0", path).is_some());

    // Inserting the 65th owner must evict owner-1 (and its snapshot entries) while keeping owner-0.
    let new_owner = "owner-64";
    cache.insert_canonical(new_owner, path, &format!("{:064x}", 64), b"world".to_vec());

    assert_eq!(cache.latest.owner_count(), SnapshotCache::MAX_OWNERS);
    assert!(cache.latest.contains_owner("owner-0"));
    assert!(!cache.latest.contains_owner("owner-1"));
    assert!(cache.latest.contains_owner(new_owner));
    assert!(!cache.entries.has_owner("owner-1"));
}

#[test]
fn latest_owner_eviction_updates_snapshot_total_bytes() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-owner-bytes.txt");
    for i in 0..SnapshotCache::MAX_OWNERS {
        let owner = format!("u-{i}");
        let sha = format!("{i:064x}");
        cache.insert_canonical(&owner, path, &sha, vec![b'a'; 16]);
    }
    let (tracked_before, actual_before, atomic_before) = cache.entries.debug_byte_totals();
    assert_eq!(tracked_before, actual_before);
    assert_eq!(atomic_before, actual_before);

    cache.insert_canonical("u-64", path, &format!("{:064x}", 64), vec![b'b'; 16]);
    let (tracked_after, actual_after, atomic_after) = cache.entries.debug_byte_totals();
    assert_eq!(tracked_after, actual_after);
    assert_eq!(atomic_after, actual_after);
    assert!(!cache.latest.contains_owner("u-0"));
}

#[test]
fn prev_sha256_tracks_distinct_versions_and_isolates_owners() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-prev-sha.txt");
    let s1 = format!("{:064x}", 1);
    let s2 = format!("{:064x}", 2);
    let s3 = format!("{:064x}", 3);

    // First version has no prev_sha256.
    cache.insert_canonical("alice", path, &s1, b"v1".to_vec());
    assert_eq!(
        cache.latest_sha256_canonical("alice", path),
        Some(s1.clone())
    );
    assert_eq!(cache.prev_sha256_canonical("alice", path), None);

    // Same version must not overwrite prev_sha256.
    cache.insert_canonical("alice", path, &s1, b"v1".to_vec());
    assert_eq!(cache.prev_sha256_canonical("alice", path), None);

    // Distinct written second version records s1 as prev_sha256.
    cache.record_written_canonical("alice", path, &s2, b"v2".to_vec());
    assert_eq!(
        cache.latest_sha256_canonical("alice", path),
        Some(s2.clone())
    );
    assert_eq!(cache.prev_sha256_canonical("alice", path), Some(s1.clone()));

    // Re-writing same s2 preserves s1 as prev_sha256.
    cache.record_written_canonical("alice", path, &s2, b"v2".to_vec());
    assert_eq!(cache.prev_sha256_canonical("alice", path), Some(s1.clone()));

    // Bob is strictly isolated from Alice's history.
    assert_eq!(cache.prev_sha256_canonical("bob", path), None);
    cache.record_written_canonical("bob", path, &s3, b"v3".to_vec());
    assert_eq!(cache.prev_sha256_canonical("bob", path), None);
    assert_eq!(cache.prev_sha256_canonical("alice", path), Some(s1));

    // Reading/consuming clears prev_sha256 so consecutive read(diff:true) returns unchanged.
    cache.clear_prev_sha256_canonical("alice", path);
    assert_eq!(cache.prev_sha256_canonical("alice", path), None);
}

#[test]
fn owner_eviction_clears_prev_sha256() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-prev-evict.txt");
    let s1 = format!("{:064x}", 1);
    let s2 = format!("{:064x}", 2);

    cache.insert_canonical("owner-0", path, &s1, b"v1".to_vec());
    cache.record_written_canonical("owner-0", path, &s2, b"v2".to_vec());
    assert_eq!(cache.prev_sha256_canonical("owner-0", path), Some(s1));

    for i in 1..SnapshotCache::MAX_OWNERS {
        let owner = format!("owner-{i}");
        let sha = format!("{i:064x}");
        cache.insert_canonical(&owner, path, &sha, b"x".to_vec());
    }
    // Inserting one more owner evicts owner-0 (the least recently active).
    cache.insert_canonical("owner-64", path, &format!("{:064x}", 64), b"y".to_vec());
    assert_eq!(cache.prev_sha256_canonical("owner-0", path), None);
    assert_eq!(cache.latest_sha256_canonical("owner-0", path), None);
}

#[test]
fn sha256_bytes_roundtrip_and_prefix_matching() {
    let upper = "0123456789ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef";
    let lower = upper.to_ascii_lowercase();
    let digest = digest::Sha256Bytes::from_hex(upper).expect("valid 64-hex digest");
    assert_eq!(digest.to_hex(), lower);
    assert!(digest.matches_hex_prefix(&lower[..8]));
    assert!(digest.matches_hex_prefix(&lower[..9]));
    assert!(digest.matches_hex_prefix(&lower));
    assert!(!digest.matches_hex_prefix("01234568"));
    assert!(!digest.matches_hex_prefix("012345679"));
    assert!(digest::Sha256Bytes::from_hex("abc12345").is_none());

    let raw = DigestKey::from_digest_str("abc12345");
    assert!(raw.matches_str("abc12345"));
    assert!(raw.matches_hex_prefix("abc1"));
    assert_eq!(raw.to_hex_string(), "abc12345");
}

#[test]
fn single_max_file_fits_in_shard() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-one-mib.bin");
    let sha = format!("{:064x}", 42);
    cache.insert_canonical(
        "owner",
        path,
        &sha,
        vec![b'x'; SnapshotCache::MAX_SINGLE_FILE],
    );
    let hit = cache.get_prefix_canonical("owner", path, &sha[..16]);
    assert!(hit.is_some());
    assert_eq!(hit.unwrap().1.len(), SnapshotCache::MAX_SINGLE_FILE);
}

#[test]
fn two_large_versions_coexist_in_same_shard_while_global_cap_holds() {
    let cache = SnapshotCache::default();
    let path = Path::new("/tmp/test-700k-diff.rs");
    let s1 = format!("{:064x}", 101);
    let s2 = format!("{:064x}", 102);
    cache.insert_canonical("alice", path, &s1, vec![b'a'; 700 * 1024]);
    cache.record_written_canonical("alice", path, &s2, vec![b'b'; 700 * 1024]);

    // Both v1 and v2 (> 512 KiB each) must remain resident in the same path shard for since_sha256 diffs.
    assert!(
        cache
            .get_prefix_canonical("alice", path, &s1[..16])
            .is_some()
    );
    assert!(
        cache
            .get_prefix_canonical("alice", path, &s2[..16])
            .is_some()
    );

    // Filling 24 distinct 900 KiB files across shards must never breach the 8 MiB global cap.
    for i in 0..24usize {
        let p = std::path::PathBuf::from(format!("/tmp/global-cap-{i}.bin"));
        let sha = format!("{:064x}", 200 + i);
        cache.insert_canonical("alice", &p, &sha, vec![b'z'; 900 * 1024]);
    }
    let (tracked, actual, atomic) = cache.entries.debug_byte_totals();
    assert_eq!(tracked, actual);
    assert_eq!(atomic, actual);
    assert!(
        actual <= 8 * 1024 * 1024,
        "expected global snapshot bytes <= 8 MiB, got {actual}"
    );
}

#[cfg(windows)]
#[test]
fn windows_normalize_cache_path_uses_unicode_lowercase() {
    let upper = Path::new(r"C:\Proj\ÜBER.TXT");
    let lower = Path::new(r"c:\proj\über.txt");
    assert_eq!(normalize_cache_path(upper), normalize_cache_path(lower));

    let cache = SnapshotCache::default();
    let sha = format!("{:064x}", 7);
    cache.insert_canonical("owner", upper, &sha, b"data".to_vec());
    assert_eq!(cache.latest_sha256_canonical("owner", lower), Some(sha));
}

#[test]
fn bounded_lru_upsert_evicts_on_existing_key_growth() {
    let mut lru: BoundedLru<&'static str, Vec<u8>, 4, 10> = BoundedLru::default();
    assert!(
        lru.upsert(|k| *k == "a", || "a", vec![0; 4], Vec::len)
            .is_empty()
    );
    assert!(
        lru.upsert(|k| *k == "b", || "b", vec![0; 4], Vec::len)
            .is_empty()
    );
    assert_eq!(lru.total_bytes, 8);

    // Growing "a" from 4 to 7 bytes makes total 4 + 7 = 11 > 10, so "b" must be evicted.
    let evicted = lru.upsert(|k| *k == "a", || "a", vec![1; 7], Vec::len);
    assert_eq!(evicted, vec!["b"]);
    assert_eq!(lru.total_bytes, 7);
    assert_eq!(lru.items.len(), 1);
    assert_eq!(lru.items[0].0, "a");
}
