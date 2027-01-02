use srx_sys::*;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-sys-test-{name}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    if let Err(e) = fs::create_dir_all(&dir) {
        panic!("create_dir_all failed: {e}");
    }
    dir
}

#[test]
fn read_capped_and_atomic_write_enforce_root_confinement() {
    let root = temp_dir("fs");
    let outside = temp_dir("outside");
    let secret = outside.join("secret.txt");
    if let Err(e) = fs::write(&secret, b"top-secret") {
        panic!("write secret failed: {e}");
    }

    let confined = match ConfinedDir::open(&root) {
        Ok(c) => c,
        Err(e) => panic!("open confined root failed: {e}"),
    };
    let fs_impl = NativeFs;

    // Atomic write succeeds and leaves zero stray temp files inside plan/tasks/.
    if let Err(e) = fs_impl.write_atomic_under(&confined, "plan/tasks/t-1.md", b"0123456789abcdef")
    {
        panic!("write_atomic_under failed: {e}");
    }
    let entries: Vec<_> = match fs::read_dir(root.join("plan/tasks")) {
        Ok(rd) => rd.filter_map(Result::ok).collect(),
        Err(e) => panic!("read_dir failed: {e}"),
    };
    assert_eq!(entries.len(), 1);

    // read_capped_under truncates at max_bytes.
    let slice = match fs_impl.read_capped_under(&confined, "plan/tasks/t-1.md", 8) {
        Ok(b) => b,
        Err(e) => panic!("read_capped_under failed: {e}"),
    };
    assert_eq!(slice, b"01234567");

    // Traversal and absolute paths fail closed.
    assert!(matches!(
        fs_impl.read_capped_under(&confined, "../outside/secret.txt", 32),
        Err(SysError::PathTraversal(_))
    ));
    assert!(matches!(
        fs_impl.read_capped_under(&confined, "/etc/passwd", 32),
        Err(SysError::PathTraversal(_))
    ));

    #[cfg(unix)]
    {
        // Parent directory symlink escape rejected.
        let link_dir = root.join("plan/escape");
        if let Err(e) = std::os::unix::fs::symlink(&outside, &link_dir) {
            panic!("symlink dir failed: {e}");
        }
        assert!(matches!(
            fs_impl.read_capped_under(&confined, "plan/escape/secret.txt", 32),
            Err(SysError::PathTraversal(_))
        ));

        // Leaf symlink rejected for both read and write.
        let link_file = root.join("plan/tasks/t-link.md");
        if let Err(e) = std::os::unix::fs::symlink(&secret, &link_file) {
            panic!("symlink file failed: {e}");
        }
        assert!(matches!(
            fs_impl.read_capped_under(&confined, "plan/tasks/t-link.md", 32),
            Err(SysError::PathTraversal(_))
        ));
        assert!(matches!(
            fs_impl.write_atomic_under(&confined, "plan/tasks/t-link.md", b"nope"),
            Err(SysError::PathTraversal(_))
        ));

        // FIFO special file rejected without blocking.
        let fifo = root.join("plan/tasks/t-fifo.md");
        let fifo_c = match std::ffi::CString::new(fifo.to_string_lossy().as_bytes()) {
            Ok(c) => c,
            Err(e) => panic!("cstring failed: {e}"),
        };
        let status = std::process::Command::new("mkfifo")
            .arg(fifo_c.to_string_lossy().as_ref())
            .status();
        if let Ok(st) = status
            && st.success()
        {
            assert!(matches!(
                fs_impl.read_capped_under(&confined, "plan/tasks/t-fifo.md", 32),
                Err(SysError::PathTraversal(_))
            ));
        }
    }

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn advisory_file_lock_denies_double_lock_and_releases() {
    let dir = temp_dir("lock");
    let lock_path = dir.join("plan.lock");
    let lock_str = lock_path.to_string_lossy();
    let locker = AdvisoryFileLock::new();
    assert!(matches!(locker.try_lock_exclusive(&lock_str), Ok(true)));
    assert!(matches!(locker.try_lock_exclusive(&lock_str), Ok(false)));
    let locker2 = AdvisoryFileLock::new();
    assert!(matches!(locker2.try_lock_exclusive(&lock_str), Ok(false)));
    if let Err(e) = locker.unlock(&lock_str) {
        panic!("unlock failed: {e}");
    }
    assert!(matches!(locker2.try_lock_exclusive(&lock_str), Ok(true)));
    let _ = fs::remove_dir_all(&dir);
}

// Child exit codes for the cross-process lock race harness below.
#[cfg(unix)]
const LOCK_RACE_ACQUIRED: i32 = 10;
#[cfg(unix)]
const LOCK_RACE_CONTENDED: i32 = 11;
#[cfg(unix)]
const LOCK_RACE_ERRORED: i32 = 12;
#[cfg(unix)]
const LOCK_RACE_DOUBLE_HOLD: i32 = 20;

#[cfg(unix)]
#[test]
fn concurrent_processes_create_fresh_lock_with_single_holder() {
    // Child mode: contend for one shared lock path, then exit with a status code.
    if let Ok(path) = std::env::var("SRX_SYS_LOCK_RACE_CHILD") {
        let locker = AdvisoryFileLock::new();
        let code = match locker.try_lock_exclusive(&path) {
            Ok(true) => {
                // The sentinel exists only while a process holds the lock. A second
                // concurrent holder would fail the exclusive create and prove a breach.
                let sentinel = format!("{path}.held");
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&sentinel)
                {
                    Ok(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(60));
                        let _ = fs::remove_file(&sentinel);
                        LOCK_RACE_ACQUIRED
                    }
                    Err(_) => LOCK_RACE_DOUBLE_HOLD,
                }
            }
            Ok(false) => LOCK_RACE_CONTENDED,
            Err(_) => LOCK_RACE_ERRORED,
        };
        std::process::exit(code);
    }

    // Parent mode: many processes race to create and lock one fresh file per round.
    let dir = temp_dir("lockrace");
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
    let lock_path = dir.join("srxd-boot.lock");
    let procs = 16usize;
    let rounds = 6usize;
    for _ in 0..rounds {
        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(format!("{}.held", lock_path.to_string_lossy()));
        let children: Vec<_> = (0..procs)
            .map(|_| {
                std::process::Command::new(&exe)
                    .args([
                        "--exact",
                        "concurrent_processes_create_fresh_lock_with_single_holder",
                    ])
                    .env(
                        "SRX_SYS_LOCK_RACE_CHILD",
                        lock_path.to_string_lossy().as_ref(),
                    )
                    .env("RUST_TEST_THREADS", "1")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap_or_else(|e| panic!("spawn child failed: {e}"))
            })
            .collect();
        let mut acquired = 0usize;
        for mut child in children {
            let status = child
                .wait()
                .unwrap_or_else(|e| panic!("wait child failed: {e}"));
            match status.code() {
                Some(LOCK_RACE_ACQUIRED) => acquired += 1,
                Some(LOCK_RACE_CONTENDED) => {}
                Some(LOCK_RACE_ERRORED) => panic!("child surfaced a lock error (ENOENT race)"),
                Some(LOCK_RACE_DOUBLE_HOLD) => panic!("two processes held the lock together"),
                other => panic!("unexpected child status: {other:?}"),
            }
        }
        assert!(acquired >= 1, "at least one process must acquire the lock");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ensure_daemon_ready_starts_srxd_after_the_old_one_releases_its_lock() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let dir = temp_dir("bootwait");
    let lock_path = dir.join("srxd.lock").to_string_lossy().into_owned();
    let ready = AtomicBool::new(false);
    let spawns = AtomicUsize::new(0);
    let start = |timeout_ms| {
        ensure_daemon_ready(
            &DaemonBootOptions {
                state_dir: dir.clone(),
                startup_timeout: Duration::from_millis(timeout_ms),
                initial_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
            },
            |_| ready.load(Ordering::SeqCst),
            |_| {
                spawns.fetch_add(1, Ordering::SeqCst);
                ready.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
    };

    // A daemon that keeps its lock and does not answer: no second daemon starts.
    let old = AdvisoryFileLock::new();
    assert!(matches!(old.try_lock_exclusive(&lock_path), Ok(true)));
    assert!(start(200).is_err());
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // A daemon that stops releases its lock during the wait: one new daemon starts.
    let outcome = std::thread::scope(|scope| {
        let stopping = scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(old);
        });
        let outcome = start(5_000);
        assert!(stopping.join().is_ok());
        outcome
    });
    assert!(matches!(outcome, Ok(DaemonBootOutcome::Started)));
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deterministic_tar_archive_is_reproducible_and_rejects_symlinks() {
    let src = temp_dir("tar-src");
    let out = temp_dir("tar-out");
    if let Err(e) = fs::write(src.join("b.txt"), b"beta") {
        panic!("write b failed: {e}");
    }
    if let Err(e) = fs::write(src.join("a.txt"), b"alpha") {
        panic!("write a failed: {e}");
    }

    let archiver = DeterministicTarArchive;
    let tar1 = out.join("1.tar");
    let tar2 = out.join("2.tar");
    if let Err(e) = archiver.write_deterministic(&src.to_string_lossy(), &tar1.to_string_lossy()) {
        panic!("tar1 failed: {e}");
    }
    if let Err(e) = archiver.write_deterministic(&src.to_string_lossy(), &tar2.to_string_lossy()) {
        panic!("tar2 failed: {e}");
    }
    let b1 = fs::read(&tar1).unwrap_or_else(|e| panic!("read tar1 failed: {e}"));
    let b2 = fs::read(&tar2).unwrap_or_else(|e| panic!("read tar2 failed: {e}"));
    assert_eq!(b1, b2);

    #[cfg(unix)]
    {
        if let Err(e) = std::os::unix::fs::symlink(src.join("a.txt"), src.join("link.txt")) {
            panic!("symlink failed: {e}");
        }
        assert!(matches!(
            archiver.write_deterministic(&src.to_string_lossy(), &tar1.to_string_lossy()),
            Err(SysError::PathTraversal(_))
        ));
        let _ = fs::remove_file(src.join("link.txt"));

        // Destination symlink rejected.
        let dst_link = out.join("dst-link.tar");
        if let Err(e) = std::os::unix::fs::symlink(out.join("real.tar"), &dst_link) {
            panic!("dst symlink failed: {e}");
        }
        assert!(matches!(
            archiver.write_deterministic(&src.to_string_lossy(), &dst_link.to_string_lossy()),
            Err(SysError::PathTraversal(_))
        ));
    }

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn event_coalescer_batches_and_flushes_sorted_unique_paths() {
    let mut coalescer = DefaultEventCoalescer::default();
    assert!(coalescer.push_path("b.md".into(), 1_000).is_empty());
    assert!(coalescer.push_path("a.md".into(), 10_000_000).is_empty());
    assert!(coalescer.push_path("b.md".into(), 20_000_000).is_empty());
    let flushed = coalescer.push_path("c.md".into(), 75_001_000);
    assert_eq!(flushed, vec!["a.md", "b.md", "c.md"]);
}

#[test]
fn write_atomic_batch_under_validates_all_paths_before_writing() {
    let root = temp_dir("batch");
    let confined = match ConfinedDir::open(&root) {
        Ok(c) => c,
        Err(e) => panic!("open confined root failed: {e}"),
    };
    let fs_impl = NativeFs;

    // Valid 2-file batch writes both files atomically and round-trips.
    let valid = [
        ("reports/report-abc.md", b"# report\n".as_slice()),
        ("reports/report-abc.json", b"{\"ok\":true}".as_slice()),
    ];
    if let Err(e) = write_atomic_batch_under(&fs_impl, &confined, &valid) {
        panic!("valid batch failed: {e}");
    }
    assert_eq!(
        fs_impl
            .read_capped_under(&confined, "reports/report-abc.md", 64)
            .ok(),
        Some(b"# report\n".to_vec())
    );
    assert_eq!(
        fs_impl
            .read_capped_under(&confined, "reports/report-abc.json", 64)
            .ok(),
        Some(b"{\"ok\":true}".to_vec())
    );

    // Traversal in second path rejects the entire batch before writing the first file.
    let traversal = [
        ("reports/never-written.md", b"nope".as_slice()),
        ("../escape.json", b"bad".as_slice()),
    ];
    assert!(matches!(
        write_atomic_batch_under(&fs_impl, &confined, &traversal),
        Err(SysError::PathTraversal(_))
    ));
    assert!(!root.join("reports/never-written.md").exists());

    // Duplicate normalized target rejects the entire batch before writing.
    let duplicate = [
        ("a/b.md", b"first".as_slice()),
        ("./a/b.md", b"second".as_slice()),
    ];
    assert!(matches!(
        write_atomic_batch_under(&fs_impl, &confined, &duplicate),
        Err(SysError::PathTraversal(_))
    ));
    assert!(!root.join("a/b.md").exists());

    // Symlink in second target rejects the entire batch before writing the first file.
    #[cfg(unix)]
    {
        let outside = temp_dir("batch-outside");
        let target_secret = outside.join("secret.json");
        if let Err(e) = fs::write(&target_secret, b"keep") {
            panic!("write target secret failed: {e}");
        }
        let link_second = root.join("reports/link-second.json");
        if let Err(e) = std::os::unix::fs::symlink(&target_secret, &link_second) {
            panic!("symlink second failed: {e}");
        }
        let sym_batch = [
            ("reports/not-written-on-symlink.md", b"nope".as_slice()),
            ("reports/link-second.json", b"overwrite".as_slice()),
        ];
        assert!(matches!(
            write_atomic_batch_under(&fs_impl, &confined, &sym_batch),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!root.join("reports/not-written-on-symlink.md").exists());
        assert_eq!(
            fs::read(&target_secret).unwrap_or_else(|e| panic!("read secret failed: {e}")),
            b"keep"
        );
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&root);
}

fn raw_tar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = Vec::from(hdr);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn tar_pax_roundtrip_and_safe_extract_guards() {
    let src = temp_dir("pax-src");
    let out = temp_dir("pax-out");
    let dst = temp_dir("pax-dst");
    let deep_rel = format!("{}/{}/file.txt", "a".repeat(80), "b".repeat(80));
    let deep_file = src.join(&deep_rel);
    if let Some(p) = deep_file.parent() {
        fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir deep: {e}"));
    }
    fs::write(&deep_file, b"pax payload").unwrap_or_else(|e| panic!("write deep: {e}"));

    let archive_path = out.join("pax.tar");
    let archiver = DeterministicTarArchive;
    archiver
        .write_deterministic(&src.to_string_lossy(), &archive_path.to_string_lossy())
        .unwrap_or_else(|e| panic!("write pax tar: {e}"));

    let report = archiver
        .extract_safe(&archive_path.to_string_lossy(), &dst.to_string_lossy())
        .unwrap_or_else(|e| panic!("extract pax tar: {e}"));
    assert_eq!(report.files_extracted, 1);
    assert_eq!(
        fs::read(dst.join(&deep_rel)).unwrap_or_else(|e| panic!("read extracted: {e}")),
        b"pax payload"
    );

    // Reject absolute paths, traversal, symlinks, and hardlinks.
    for (name, flag) in [
        ("/etc/passwd", b'0'),
        ("../escape.txt", b'0'),
        ("link.txt", b'2'),
        ("hard.txt", b'1'),
    ] {
        let tar = raw_tar_entry(name, flag, b"x");
        assert!(
            matches!(
                DeterministicTarArchive::extract_safe_bytes(&tar, &dst),
                Err(SysError::PathTraversal(_))
            ),
            "expected PathTraversal for {name} flag={flag}"
        );
    }

    #[cfg(unix)]
    {
        let escape_target = out.join("outside.txt");
        fs::write(&escape_target, b"keep").unwrap_or_else(|e| panic!("write outside: {e}"));
        let pre_link = dst.join("prelink.txt");
        std::os::unix::fs::symlink(&escape_target, &pre_link)
            .unwrap_or_else(|e| panic!("symlink prelink: {e}"));
        let tar = raw_tar_entry("prelink.txt", b'0', b"evil");
        assert!(matches!(
            DeterministicTarArchive::extract_safe_bytes(&tar, &dst),
            Err(SysError::PathTraversal(_))
        ));
        assert_eq!(
            fs::read(&escape_target).unwrap_or_else(|e| panic!("read outside: {e}")),
            b"keep"
        );
    }

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&dst);
}

fn raw_tar_entry_no_eof(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = Vec::from(hdr);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    out
}

#[test]
fn tar_extract_rejects_malformed_pax_deep_paths_and_dir_collisions() {
    let out = temp_dir("pax-hard-out");
    let dst = temp_dir("pax-hard-dst");

    // Malformed PAX payloads return errors instead of panicking.
    for bad_pax in [
        b"1 path=a\n".as_slice(),
        b"10 path=\xC3\xA9\n".as_slice(),
        b"garbage_no_space".as_slice(),
        b"10 path=ab".as_slice(),
        b"16 linkpath=x/y\n".as_slice(),
        b"11 size=99\n".as_slice(),
    ] {
        let mut tar = raw_tar_entry_no_eof("PaxHeaders.0/bad", b'x', bad_pax);
        tar.extend_from_slice(&raw_tar_entry("safe.txt", b'0', b"ok"));
        assert!(
            DeterministicTarArchive::extract_safe_bytes(&tar, &dst).is_err(),
            "expected error for malformed PAX payload: {:?}",
            String::from_utf8_lossy(bad_pax)
        );
    }

    // Consecutive PAX headers are rejected.
    let mut consec = raw_tar_entry_no_eof("PaxHeaders.0/a", b'x', b"10 path=a\n");
    consec.extend_from_slice(&raw_tar_entry_no_eof(
        "PaxHeaders.0/b",
        b'x',
        b"10 path=b\n",
    ));
    consec.extend_from_slice(&raw_tar_entry("b", b'0', b"x"));
    assert!(DeterministicTarArchive::extract_safe_bytes(&consec, &dst).is_err());

    // Dangling PAX header at EOF is rejected.
    let mut dangling = raw_tar_entry_no_eof("PaxHeaders.0/d", b'x', b"10 path=a\n");
    dangling.resize(dangling.len() + 1024, 0);
    assert!(DeterministicTarArchive::extract_safe_bytes(&dangling, &dst).is_err());

    // Excessively nested paths (> MAX_TAR_DEPTH) are rejected.
    let deep_name = format!(
        "{}/leaf.txt",
        std::iter::repeat_n("d", srx_sys::MAX_TAR_DEPTH + 1)
            .collect::<Vec<_>>()
            .join("/")
    );
    let pax_body = format!(" path={deep_name}\n");
    let mut pax_len = pax_body.len() + 1;
    let pax_rec = loop {
        let cand = format!("{pax_len}{pax_body}");
        if cand.len() == pax_len {
            break cand;
        }
        pax_len = cand.len();
    };
    let mut deep_tar = raw_tar_entry_no_eof("PaxHeaders.0/deep", b'x', pax_rec.as_bytes());
    deep_tar.extend_from_slice(&raw_tar_entry("leaf.txt", b'0', b"x"));
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&deep_tar, &dst),
        Err(SysError::PathTraversal(_))
    ));

    // Directory entry with non-zero payload is rejected.
    let bad_dir = raw_tar_entry("dir/", b'5', b"notempty");
    assert!(DeterministicTarArchive::extract_safe_bytes(&bad_dir, &dst).is_err());

    // Directory entry colliding with a regular file fails closed.
    fs::write(dst.join("file_not_dir"), b"keep").unwrap_or_else(|e| panic!("write collision: {e}"));
    let collide_dir = raw_tar_entry("file_not_dir/", b'5', b"");
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&collide_dir, &dst),
        Err(SysError::PathTraversal(_))
    ));

    #[cfg(unix)]
    {
        let real_dir = out.join("real");
        fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        let sym_dst = out.join("sym-dst");
        std::os::unix::fs::symlink(&real_dir, &sym_dst)
            .unwrap_or_else(|e| panic!("symlink dst: {e}"));
        let good_tar = raw_tar_entry("ok.txt", b'0', b"hello");
        assert!(matches!(
            DeterministicTarArchive::extract_safe_bytes(&good_tar, &sym_dst),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!real_dir.join("ok.txt").exists());

        let outside_dir = out.join("outside-dir");
        fs::create_dir_all(&outside_dir).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        let sym_sub = dst.join("sym-sub");
        std::os::unix::fs::symlink(&outside_dir, &sym_sub)
            .unwrap_or_else(|e| panic!("symlink sub: {e}"));
        let dir_tar = raw_tar_entry("sym-sub/child/", b'5', b"");
        assert!(matches!(
            DeterministicTarArchive::extract_safe_bytes(&dir_tar, &dst),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!outside_dir.join("child").exists());
    }

    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&dst);
}

fn raw_tar_entry_meta(
    name: &str,
    typeflag: u8,
    uid: u64,
    gid: u64,
    mtime: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(format!("{uid:07o}\0").as_bytes());
    hdr[116..124].copy_from_slice(format!("{gid:07o}\0").as_bytes());
    hdr[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
    hdr[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = Vec::from(hdr);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    out
}

#[test]
fn tar_extract_rejects_duplicates_nondeterminism_and_decompression_bombs() {
    let _ = srx_sys::MAX_PAX_PAYLOAD_BYTES;
    let _ = srx_sys::MAX_TAR_DECOMPRESS_RATIO;

    let src = temp_dir("det-src");
    let out = temp_dir("det-out");
    let dst = temp_dir("det-dst");
    fs::write(src.join("a.txt"), b"alpha").unwrap_or_else(|e| panic!("write a: {e}"));
    fs::write(src.join("b.txt"), b"beta").unwrap_or_else(|e| panic!("write b: {e}"));
    let archive = out.join("det.tar");
    DeterministicTarArchive
        .write_deterministic(&src.to_string_lossy(), &archive.to_string_lossy())
        .unwrap_or_else(|e| panic!("write det: {e}"));
    let det_bytes = fs::read(&archive).unwrap_or_else(|e| panic!("read det: {e}"));
    let rep = DeterministicTarArchive::extract_deterministic_bytes(&det_bytes, &dst)
        .unwrap_or_else(|e| panic!("extract det: {e}"));
    assert_eq!(rep.files_extracted, 2);

    // Duplicate exact entry rejected.
    let mut dup = raw_tar_entry_no_eof("same.txt", b'0', b"1");
    dup.extend_from_slice(&raw_tar_entry("same.txt", b'0', b"2"));
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&dup, &dst),
        Err(SysError::PathTraversal(_))
    ));

    // Case-insensitive duplicate rejected.
    let mut ci_dup = raw_tar_entry_no_eof("Skill.md", b'0', b"1");
    ci_dup.extend_from_slice(&raw_tar_entry("skill.md", b'0', b"2"));
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&ci_dup, &dst),
        Err(SysError::PathTraversal(_))
    ));

    // Duplicate PAX path= record rejected.
    let mut dup_pax = raw_tar_entry_no_eof("PaxHeaders.0/dup", b'x', b"10 path=a\n10 path=b\n");
    dup_pax.extend_from_slice(&raw_tar_entry("b", b'0', b"x"));
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&dup_pax, &dst),
        Err(SysError::PathTraversal(_))
    ));

    // Non-zero uid/gid/mtime rejected in deterministic mode.
    for (uid, gid, mtime) in [(1, 0, 0), (0, 1, 0), (0, 0, 100)] {
        let mut bad = raw_tar_entry_meta("meta.txt", b'0', uid, gid, mtime, b"x");
        bad.resize(bad.len() + 1024, 0);
        assert!(DeterministicTarArchive::extract_deterministic_bytes(&bad, &dst).is_err());
    }

    // Unsorted entries rejected in deterministic mode.
    let mut unsorted = raw_tar_entry_meta("z.txt", b'0', 0, 0, 0, b"1");
    unsorted.extend_from_slice(&raw_tar_entry_meta("a.txt", b'0', 0, 0, 0, b"2"));
    unsorted.resize(unsorted.len() + 1024, 0);
    assert!(DeterministicTarArchive::extract_deterministic_bytes(&unsorted, &dst).is_err());

    // Streaming reader passes within 100:1 and rejects bomb above 100:1.
    let stream_dst = temp_dir("stream-dst");
    let mut cursor = std::io::Cursor::new(det_bytes.clone());
    let ok = DeterministicTarArchive::extract_safe_reader(
        &mut cursor,
        det_bytes.len() as u64,
        &stream_dst,
    )
    .unwrap_or_else(|e| panic!("stream ok: {e}"));
    assert_eq!(ok.files_extracted, 2);

    let mut bomb = std::io::Cursor::new(det_bytes);
    assert!(DeterministicTarArchive::extract_safe_reader(&mut bomb, 1, &stream_dst).is_err());

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&dst);
    let _ = fs::remove_dir_all(&stream_dst);
}

#[test]
fn krn_ff_05_loopback_port_scan_and_tar_traversal_blocked() {
    let ports = LoopbackPortScanner
        .list_loopback_ports()
        .unwrap_or_else(|e| panic!("list_loopback_ports: {e}"));
    let mut sorted = ports.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(ports, sorted);

    let parent = temp_dir("ff05-parent");
    let dst = parent.join("extract");
    fs::create_dir_all(&dst).unwrap_or_else(|e| panic!("mkdir dst: {e}"));
    let tar = raw_tar_entry("../escape.txt", b'0', b"blocked");
    let err = DeterministicTarArchive::extract_safe_bytes(&tar, &dst);
    assert!(matches!(err, Err(SysError::PathTraversal(_))));
    assert!(!parent.join("escape.txt").exists());

    let _ = fs::remove_dir_all(&parent);
}
