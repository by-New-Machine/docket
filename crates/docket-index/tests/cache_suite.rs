use std::fs::File;
use std::time::{Duration, SystemTime};

use docket_index::SecureCache;
#[cfg(unix)]
use docket_index::SqliteIndex;
use docket_spec::{Blake3Digest, CaseId, RevisionNumber, SafeRelPath};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(target_os = "macos")]
#[test]
fn directory_checks_accept_only_system_aliases() -> TestResult {
    use docket_index::directory::{MissingDirectory, checked_directory};
    use std::path::Path;
    for (alias, target) in [
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
        ("/etc", "/private/etc"),
    ] {
        assert_eq!(
            checked_directory(Path::new(alias), MissingDirectory::Reject)?,
            Path::new(target)
        );
    }
    let dir = TempDir::new_in("/tmp")?;
    let link = dir.path().join("var");
    std::os::unix::fs::symlink("/private/var", &link)?;
    assert!(checked_directory(&link, MissingDirectory::Allow).is_err());
    Ok(())
}

#[test]
fn concurrent_cache_writers_can_publish_the_same_first_entry() -> TestResult {
    let dir = TempDir::new()?;
    let data = b"concurrent cache entry";
    let cache = SecureCache::new(dir.path().join("cache"), data.len() as u64)?;
    let id = CaseId::parse("concurrent")?;
    let revision = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| -> TestResult {
        let workers = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    cache.write_verified_atomic(&id, revision, &rel, data, Some(&digest), None)
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().map_err(|_| "cache writer failed")??;
        }
        Ok(())
    })?;
    let read = cache.read_verified(&id, revision, &rel, Some(&digest), None)?;
    assert_eq!(read.as_deref(), Some(data.as_slice()));
    let output = docket_spec::join_rel_components(cache.root(), "concurrent/rev-1/distilled");
    assert_eq!(std::fs::read_dir(output)?.count(), 1);
    assert_eq!(
        std::fs::read_dir(cache.root().join("concurrent"))?.count(),
        1
    );
    Ok(())
}

#[test]
fn cache_quota_still_counts_published_files_named_like_temporary_files() -> TestResult {
    let dir = TempDir::new()?;
    let cache = SecureCache::new(dir.path().join("cache"), 1)?;
    let id = CaseId::parse("quota")?;
    let revision = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/.tmp-cache-1-2-3")?;
    let data = b"oversized";
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let output = cache.write_verified_atomic(&id, revision, &rel, data, Some(&digest), None)?;
    assert!(!output.exists());
    Ok(())
}

#[test]
fn secure_cache_verifies_digests_evicts_lru_and_rejects_symlinks_and_raw() -> TestResult {
    let tmp = TempDir::new()?;
    let cache = SecureCache::new(tmp.path().join("cache"), 120)?;
    let cid = CaseId::parse("2026-12-03_t3_11111111")?;
    let rev = RevisionNumber::new(1)?;

    let raw_rel = SafeRelPath::parse("raw/t3.json")?;
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &raw_rel, b"{}", None, None)
            .is_err()
    );

    let card_rel = SafeRelPath::parse("distilled/card.json")?;
    let data = b"{\"title\":\"hello\"}";
    let b3 = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let wrong_b3 = Blake3Digest::parse("0".repeat(64))?;
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &card_rel, data, Some(&wrong_b3), None)
            .is_err()
    );
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &card_rel, data, None, None)
            .is_err()
    );
    cache.write_verified_atomic(&cid, rev, &card_rel, data, Some(&b3), None)?;
    assert!(
        cache
            .read_verified(&cid, rev, &card_rel, None, None)
            .is_err()
    );
    let loaded = cache.read_verified(&cid, rev, &card_rel, Some(&b3), None)?;
    assert_eq!(loaded.as_deref(), Some(data.as_slice()));

    #[cfg(unix)]
    {
        let link_case = CaseId::parse("2026-12-03_t3_99999999")?;
        std::os::unix::fs::symlink(
            tmp.path().join("nonexistent-target"),
            cache.root().join(link_case.as_str()),
        )?;
        let Err(read_err) = cache.read_verified(&link_case, rev, &card_rel, Some(&b3), None) else {
            return Err("symlink read must fail".into());
        };
        assert!(read_err.to_string().contains("symlink"));
        assert!(
            cache
                .write_verified_atomic(&link_case, rev, &card_rel, data, Some(&b3), None)
                .is_err()
        );

        let real_db = tmp.path().join("real.sqlite");
        let _idx = SqliteIndex::open(&real_db)?;
        let link_db = tmp.path().join("link.sqlite");
        std::os::unix::fs::symlink(&real_db, &link_db)?;
        let Err(ro_err) = SqliteIndex::open_readonly(&link_db) else {
            return Err("symlink db must fail".into());
        };
        assert!(ro_err.to_string().contains("symlink"));
    }
    Ok(())
}

#[test]
fn verified_hits_refresh_lru_and_eviction_cleans_only_orphans() -> TestResult {
    let dir = TempDir::new()?;
    let cache = SecureCache::new(dir.path().join("cache"), 6)?;
    let id = CaseId::parse("lru")?;
    let rel = SafeRelPath::parse("sanitized/nested/events")?;
    let data = b"abc";
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let write = |rev| cache.write_verified_atomic(&id, rev, &rel, data, Some(&digest), None);
    let first = RevisionNumber::new(1)?;
    let other = RevisionNumber::new(2)?;
    let now = SystemTime::now();
    let hot = write(first)?;
    let cold = write(other)?;
    let old = now - Duration::from_secs(7200);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&hot)?
        .set_modified(old)?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&cold)?
        .set_modified(now - Duration::from_secs(600))?;
    let orphan = docket_spec::join_rel_components(cache.root(), "lru/.tmp-cache-orphan");
    let active = docket_spec::join_rel_components(cache.root(), "lru/.tmp-cache-active");
    File::create(&orphan)?.set_modified(old)?;
    File::create(&active)?;
    let wrong = Blake3Digest::parse("0".repeat(64))?;
    assert!(
        cache
            .read_verified(&id, other, &rel, Some(&wrong), None)
            .is_err()
    );
    assert!(!cold.exists());
    let cold = write(other)?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&cold)?
        .set_modified(now - Duration::from_secs(600))?;
    assert!(
        cache
            .read_verified(&id, first, &rel, Some(&digest), None)?
            .is_some()
    );
    let fresh = write(RevisionNumber::new(3)?)?;
    assert!(hot.exists() && fresh.exists());
    assert!(!cold.exists());
    assert!(!docket_spec::join_rel_components(cache.root(), "lru/rev-2").exists());
    assert!(!orphan.exists());
    assert!(active.exists());
    Ok(())
}

#[test]
fn cache_budget_survives_reopen_replacement_purge_and_clone() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path().join("cache");
    let id = CaseId::parse("cache-a")?;
    let second = CaseId::parse("cache-b")?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let rev = RevisionNumber::new(1)?;
    let write = |cache: &SecureCache, id: &CaseId, bytes: &[u8]| {
        let digest = Blake3Digest::parse(blake3::hash(bytes).to_hex().to_string())?;
        cache.write_verified_atomic(id, rev, &rel, bytes, Some(&digest), None)
    };
    let old = write(&SecureCache::new(root.clone(), 10)?, &id, b"old")?;
    let cache = SecureCache::new(root, 6)?;
    let cloned = cache.clone();
    let stale = docket_spec::join_rel_components(cache.root(), "cache-a/.tmp-cache-unused");
    let past = SystemTime::now() - Duration::from_secs(7200);
    File::create(&stale)?.set_modified(past)?;
    let new = write(&cloned, &second, b"abc")?;
    write(&cache, &second, b"def")?;
    assert!(stale.exists() && old.exists() && new.exists());
    std::fs::OpenOptions::new()
        .write(true)
        .open(&old)?
        .set_modified(past)?;
    write(&cloned, &second, b"abcd")?;
    assert!(!old.exists() && !stale.exists() && new.exists());
    assert!(!cache.root().join("cache-a").exists());
    cache.purge_case(&second)?;
    assert!(!new.exists());
    write(&cloned, &id, b"123456")?;
    assert!(old.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn cache_rejects_ancestor_symlinks_and_linked_files_before_touching_them() -> TestResult {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TempDir::new()?;
    let outside = dir.path().join("outside");
    fs::create_dir(&outside)?;
    let alias = dir.path().join("alias");
    symlink(&outside, &alias)?;
    assert!(SecureCache::new(alias.join("cache"), 1024).is_err());
    assert!(!outside.join("cache").exists());
    let cache = SecureCache::new(dir.path().join("cache"), 1024)?;
    let bytes = b"candidate";
    let id = CaseId::parse("safety")?;
    let rev = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let digest = Blake3Digest::parse(blake3::hash(bytes).to_hex().to_string())?;
    let file = cache.write_verified_atomic(&id, rev, &rel, bytes, Some(&digest), None)?;
    assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
    assert_eq!(cache.root().metadata()?.permissions().mode() & 0o777, 0o700);
    let linked = outside.join("hardlink");
    fs::hard_link(&file, &linked)?;
    let previous = linked.metadata()?.modified()?;
    assert!(
        cache
            .read_verified(&id, rev, &rel, Some(&digest), None)
            .is_err()
    );
    assert_eq!(linked.metadata()?.modified()?, previous);
    Ok(())
}

#[test]
fn sha_and_blake_are_both_required_when_supplied_and_replacement_is_atomic() -> TestResult {
    use docket_spec::HexDigest64;

    let dir = TempDir::new()?;
    let cache = SecureCache::new(dir.path().join("cache"), 12)?;
    let id = CaseId::parse("both")?;
    let rev = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("sanitized/data")?;
    let data = b"abc";
    let sha = HexDigest64::parse(
        "sha256",
        concat!(
            "ba7816bf8f01cfea414140de5dae2223",
            "b00361a396177a9cb410ff61f20015ad"
        ),
    )?;
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let invalid = HexDigest64::parse("sha256", "0".repeat(64))?;
    let path = cache.write_verified_atomic(&id, rev, &rel, data, None, Some(&sha))?;
    let past = SystemTime::now() - Duration::from_secs(300);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_modified(past)?;
    let before = path.metadata()?.modified()?;
    assert!(
        cache
            .read_verified(&id, rev, &rel, Some(&digest), Some(&invalid))
            .is_err()
    );
    assert!(!path.exists());
    assert!(
        cache
            .write_verified_atomic(&id, rev, &rel, b"new", None, Some(&invalid))
            .is_err()
    );
    assert!(!path.exists());
    let path = cache.write_verified_atomic(&id, rev, &rel, data, None, Some(&sha))?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_modified(past)?;
    let before_hit = path.metadata()?.modified()?;
    let hit = cache.read_verified(&id, rev, &rel, Some(&digest), Some(&sha))?;
    assert_eq!(hit.as_deref(), Some(data.as_slice()));
    assert!(path.metadata()?.modified()? > before_hit);
    assert!(path.metadata()?.modified()? > before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn swapped_directories_and_symlinked_entries_cannot_redirect_reads_writes_or_cleanup() -> TestResult
{
    use std::fs;
    use std::os::unix::fs::symlink;
    let dir = TempDir::new()?;
    let parent = dir.path().join("parent");
    let cache = SecureCache::new(parent.join("root"), 4)?;
    let id = CaseId::parse("swap")?;
    let rev = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/card")?;
    let bytes = b"data";
    let digest = Blake3Digest::parse(blake3::hash(bytes).to_hex().to_string())?;
    let write = || cache.write_verified_atomic(&id, rev, &rel, bytes, Some(&digest), None);
    let read = || cache.read_verified(&id, rev, &rel, Some(&digest), None);
    let outside = dir.path().join("outside");
    fs::create_dir(&outside)?;
    let target = outside.join("data");
    fs::write(&target, bytes)?;
    let path = write()?;
    fs::rename(&path, dir.path().join("save"))?;
    symlink(&target, &path)?;
    assert!(read().is_err() && write().is_err());
    let outside_dir = dir.path().join("saved");
    fs::rename(&parent, &outside_dir)?;
    symlink(&outside_dir, &parent)?;
    assert!(read().is_err() && write().is_err());
    assert!(cache.purge_case(&id).is_err());
    assert!(
        outside_dir
            .join("root/swap/rev-1/distilled/card")
            .is_symlink()
    );
    assert_eq!(fs::read(&target)?, bytes);
    Ok(())
}

#[test]
fn concurrent_eviction_cannot_remove_a_writers_staging_directory() -> TestResult {
    let dir = TempDir::new()?;
    let cache = SecureCache::new(dir.path().join("cache"), 1)?;
    let id = CaseId::parse("pressure")?;
    let rel = SafeRelPath::parse("sanitized/card")?;
    let bytes = b"always larger than quota";
    let digest = Blake3Digest::parse(blake3::hash(bytes).to_hex().to_string())?;
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| -> TestResult {
        let workers = (0..4)
            .map(|_| {
                scope.spawn(|| -> Result<(), docket_index::IndexError> {
                    start.wait();
                    for revision in 1..=16 {
                        cache.write_verified_atomic(
                            &id,
                            RevisionNumber::new(revision)?,
                            &rel,
                            bytes,
                            Some(&digest),
                            None,
                        )?;
                    }
                    Ok(())
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().map_err(|_| "cache writer failed")??;
        }
        Ok(())
    })?;
    assert_eq!(std::fs::read_dir(cache.root())?.count(), 0);
    Ok(())
}

#[test]
fn corrupted_cache_entry_is_removed_so_next_read_misses() -> TestResult {
    use docket_spec::HexDigest64;

    let dir = TempDir::new()?;
    let data = b"hello world";
    let cache = SecureCache::new(dir.path().join("cache"), data.len() as u64)?;
    let id = CaseId::parse("self-heal")?;
    let rev = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("sanitized/payload.json")?;
    let b3 = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let sha = HexDigest64::parse(
        "sha256",
        concat!(
            "b94d27b9934d3e08a52e52d7da7dabfa",
            "c484efe37a5380ee9088f7ace2efcde9"
        ),
    )?;

    let path = cache.write_verified_atomic(&id, rev, &rel, data, Some(&b3), Some(&sha))?;
    assert_eq!(
        cache
            .read_verified(&id, rev, &rel, Some(&b3), Some(&sha))?
            .as_deref(),
        Some(data.as_slice())
    );

    std::fs::write(&path, b"corrupt-byt")?;
    assert!(
        cache
            .read_verified(&id, rev, &rel, Some(&b3), Some(&sha))
            .is_err()
    );
    assert!(!path.exists());
    assert!(
        cache
            .read_verified(&id, rev, &rel, Some(&b3), Some(&sha))?
            .is_none()
    );

    cache.write_verified_atomic(&id, rev, &rel, data, Some(&b3), Some(&sha))?;
    assert_eq!(
        cache
            .read_verified(&id, rev, &rel, Some(&b3), Some(&sha))?
            .as_deref(),
        Some(data.as_slice())
    );
    Ok(())
}

#[test]
fn lru_eviction_scales_over_1200_entries_without_budget_drift() -> TestResult {
    let dir = TempDir::new()?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let rev = RevisionNumber::new(1)?;
    let payload = [b'x'; 64];
    let digest = Blake3Digest::parse(blake3::hash(&payload).to_hex().to_string())?;
    // Hold at most 100 entries (6,400 bytes) while inserting 1,200 distinct cases.
    let max_entries = 100u64;
    let cache = SecureCache::new(dir.path().join("cache"), max_entries * payload.len() as u64)?;

    let mut paths = Vec::with_capacity(1_201);
    for i in 0..1_201_u32 {
        let cid = CaseId::parse(format!("scale-{i:04}"))?;
        let p = cache.write_verified_atomic(&cid, rev, &rel, &payload, Some(&digest), None)?;
        paths.push((cid, p));
        // Refresh entry 1100 at i=1150 so entry 1101 becomes older and is evicted at i=1200.
        if i == 1_150 {
            let hot_id = &paths[1_100].0;
            assert!(
                cache
                    .read_verified(hot_id, rev, &rel, Some(&digest), None)?
                    .is_some()
            );
        }
    }

    // Count actual files remaining on disk and verify zero drift from the 100-entry budget.
    let mut on_disk = 0u64;
    for (_, path) in &paths {
        if path.exists() {
            on_disk += 1;
        }
    }
    assert_eq!(on_disk, max_entries);
    // Entry 1100 was touched at i=1150, so it stays resident while entry 1101 is evicted.
    assert!(paths[1_100].1.exists());
    assert!(!paths[1_101].1.exists());
    assert!(paths[1_200].1.exists());
    assert!(!paths[0].1.exists());
    Ok(())
}

#[test]
fn read_verified_racing_with_purge_cannot_resurrect_phantom_budget() -> TestResult {
    let dir = TempDir::new()?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let rev = RevisionNumber::new(1)?;
    let payload = [b'p'; 32];
    let digest = Blake3Digest::parse(blake3::hash(&payload).to_hex().to_string())?;
    // Budget fits exactly two 32-byte entries.
    let cache = SecureCache::new(dir.path().join("cache"), 64)?;

    let victim = CaseId::parse("race-victim")?;
    let keep_a = CaseId::parse("race-keep-a")?;
    let keep_b = CaseId::parse("race-keep-b")?;

    for round in 0..32_u32 {
        let rev_n = RevisionNumber::new(round + 1)?;
        cache.write_verified_atomic(&victim, rev_n, &rel, &payload, Some(&digest), None)?;
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| -> TestResult {
            let reader = scope.spawn(|| {
                barrier.wait();
                let _ = cache.read_verified(&victim, rev_n, &rel, Some(&digest), None);
            });
            let purger = scope.spawn(|| {
                barrier.wait();
                cache.purge_case(&victim)
            });
            reader.join().map_err(|_| "reader panicked")?;
            purger.join().map_err(|_| "purger panicked")??;
            Ok(())
        })?;
    }

    assert!(!cache.root().join(victim.as_str()).exists());
    // If any racing `touch` resurrected phantom bytes for `victim`, writing two 32-byte entries
    // into a 64-byte budget would evict `keep_a`. Both must stay resident.
    let path_a = cache.write_verified_atomic(&keep_a, rev, &rel, &payload, Some(&digest), None)?;
    let path_b = cache.write_verified_atomic(&keep_b, rev, &rel, &payload, Some(&digest), None)?;
    assert!(path_a.exists());
    assert!(path_b.exists());
    Ok(())
}

#[test]
fn external_deletion_followed_by_purge_or_eviction_succeeds_with_accurate_budget() -> TestResult {
    let dir = TempDir::new()?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let rev = RevisionNumber::new(1)?;
    let payload = [b'e'; 16];
    let digest = Blake3Digest::parse(blake3::hash(&payload).to_hex().to_string())?;

    // Part A: external deletion + purge_case must still drop in-memory budget accounting.
    let cache_a = SecureCache::new(dir.path().join("cache-a"), 32)?;
    let id1 = CaseId::parse("ext-purge-1")?;
    let id2 = CaseId::parse("ext-purge-2")?;
    let id3 = CaseId::parse("ext-purge-3")?;
    let p1 = cache_a.write_verified_atomic(&id1, rev, &rel, &payload, Some(&digest), None)?;
    let p2 = cache_a.write_verified_atomic(&id2, rev, &rel, &payload, Some(&digest), None)?;
    assert!(p1.exists() && p2.exists());
    std::fs::remove_dir_all(cache_a.root().join(id1.as_str()))?;
    cache_a.purge_case(&id1)?;
    let p3 = cache_a.write_verified_atomic(&id3, rev, &rel, &payload, Some(&digest), None)?;
    assert!(
        p2.exists() && p3.exists(),
        "purge_case on an already-deleted dir must reclaim its in-memory budget"
    );

    // Part B: external deletion + write triggering evict_lru must succeed without NotFound.
    let cache_b = SecureCache::new(dir.path().join("cache-b"), 32)?;
    let e1 = CaseId::parse("ext-evict-1")?;
    let e2 = CaseId::parse("ext-evict-2")?;
    let e3 = CaseId::parse("ext-evict-3")?;
    let ep1 = cache_b.write_verified_atomic(&e1, rev, &rel, &payload, Some(&digest), None)?;
    let ep2 = cache_b.write_verified_atomic(&e2, rev, &rel, &payload, Some(&digest), None)?;
    assert!(ep1.exists() && ep2.exists());
    std::fs::remove_dir_all(cache_b.root().join(e1.as_str()))?;
    let ep3 = cache_b.write_verified_atomic(&e3, rev, &rel, &payload, Some(&digest), None)?;
    assert!(ep2.exists() && ep3.exists());
    Ok(())
}

#[test]
fn startup_scan_cleans_aged_orphan_temps_and_lists_cached_case_ids() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path().join("cache");
    let valid_case = CaseId::parse("2026-12-03_t3_12345678")?;
    let rev = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let data = b"{\"ok\":true}";
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;

    {
        let initial = SecureCache::new(&root, 1024)?;
        initial.write_verified_atomic(&valid_case, rev, &rel, data, Some(&digest), None)?;
    }

    let old_time = SystemTime::now() - Duration::from_secs(7200);
    let root_orphan = root.join(".tmp-cache-root-orphan");
    let case_orphan = root
        .join(valid_case.as_str())
        .join(".tmp-cache-case-orphan");
    let fresh_tmp = root.join(valid_case.as_str()).join(".tmp-cache-fresh");
    File::create(&root_orphan)?.set_modified(old_time)?;
    File::create(&case_orphan)?.set_modified(old_time)?;
    File::create(&fresh_tmp)?;
    std::fs::create_dir(root.join("not a valid case id"))?;

    let reopened = SecureCache::new(&root, 1024)?;
    assert!(!root_orphan.exists());
    assert!(!case_orphan.exists());
    assert!(fresh_tmp.exists());
    assert_eq!(reopened.cached_case_ids()?, vec![valid_case]);
    Ok(())
}
