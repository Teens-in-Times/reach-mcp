use super::*;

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

    let st = crate::util::lock_reset_on_poison(&cache.inner);
    assert_eq!(st.latest.len(), SnapshotCache::MAX_OWNERS);
    assert!(st.latest.contains_key("owner-0"));
    assert!(!st.latest.contains_key("owner-1"));
    assert!(st.latest.contains_key(new_owner));
    assert!(st.entries.items.iter().all(|(k, _)| k.owner != "owner-1"));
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
    let expected_before: usize = {
        let st = crate::util::lock_reset_on_poison(&cache.inner);
        st.entries
            .items
            .iter()
            .map(|(_, e)| e.snap.mem_bytes())
            .sum()
    };
    assert_eq!(
        crate::util::lock_reset_on_poison(&cache.inner)
            .entries
            .total_bytes,
        expected_before
    );

    cache.insert_canonical("u-64", path, &format!("{:064x}", 64), vec![b'b'; 16]);
    let st = crate::util::lock_reset_on_poison(&cache.inner);
    let expected_after: usize = st
        .entries
        .items
        .iter()
        .map(|(_, e)| e.snap.mem_bytes())
        .sum();
    assert_eq!(st.entries.total_bytes, expected_after);
    assert!(!st.latest.contains_key("u-0"));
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
