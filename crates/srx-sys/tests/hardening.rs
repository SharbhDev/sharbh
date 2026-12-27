#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

#[cfg(unix)]
use srx_sys::{AdvisoryFileLock, FileLock};
use srx_sys::{CowClone, DeterministicTarArchive, NativeCowClone, SysError, TarArchive};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn unique_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-sys-hard-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(e) = fs::create_dir_all(&dir) {
        panic!("create temp dir failed: {e}");
    }
    dir
}

#[test]
fn deterministic_tar_supports_ustar_prefix_and_rejects_fifo_and_dir_dst() {
    let src = unique_dir("tar-src");
    let out = unique_dir("tar-out");
    let deep_dir = src
        .join("a".repeat(45))
        .join("b".repeat(45))
        .join("c".repeat(30));
    if let Err(e) = fs::create_dir_all(&deep_dir) {
        panic!("mkdir deep_dir failed: {e}");
    }
    let file_path = deep_dir.join("payload.txt");
    if let Err(e) = fs::write(&file_path, b"ustar-prefix-ok") {
        panic!("write deep file failed: {e}");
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
    let b1 = match fs::read(&tar1) {
        Ok(b) => b,
        Err(e) => panic!("read tar1 failed: {e}"),
    };
    let b2 = match fs::read(&tar2) {
        Ok(b) => b,
        Err(e) => panic!("read tar2 failed: {e}"),
    };
    assert_eq!(b1, b2);

    // Check USTAR name (0..100) and prefix (345..500) contain split segments.
    let name_field = match std::str::from_utf8(&b1[..100]) {
        Ok(s) => s.trim_end_matches('\0'),
        Err(e) => panic!("name utf8: {e}"),
    };
    let prefix_field = match std::str::from_utf8(&b1[345..500]) {
        Ok(s) => s.trim_end_matches('\0'),
        Err(e) => panic!("prefix utf8: {e}"),
    };
    assert!(!prefix_field.is_empty());
    assert!(name_field.ends_with("payload.txt"));

    // Existing directory destination must fail closed.
    let dir_dst = out.join("existing-dir");
    if let Err(e) = fs::create_dir_all(&dir_dst) {
        panic!("mkdir dir_dst failed: {e}");
    }
    assert!(matches!(
        archiver.write_deterministic(&src.to_string_lossy(), &dir_dst.to_string_lossy()),
        Err(SysError::PathTraversal(_))
    ));

    // FIFO inside source must fail closed without hanging.
    #[cfg(unix)]
    {
        let fifo_src = unique_dir("tar-fifo");
        let fifo = fifo_src.join("pipe");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if let Ok(st) = status
            && st.success()
        {
            let started = std::time::Instant::now();
            let res =
                archiver.write_deterministic(&fifo_src.to_string_lossy(), &tar1.to_string_lossy());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(matches!(res, Err(SysError::PathTraversal(_))));
        }
        let _ = fs::remove_dir_all(&fifo_src);
    }

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn native_cow_clone_rejects_nested_source_and_destination() {
    let src = unique_dir("clone-nest-src");
    if let Err(e) = fs::create_dir_all(src.join("real")) {
        panic!("mkdir real failed: {e}");
    }
    if let Err(e) = fs::write(src.join("data.txt"), b"nested") {
        panic!("write data.txt failed: {e}");
    }
    let cloner = NativeCowClone;

    // A missing destination inside the source is rejected before any directory is created.
    let inner = src.join("sub");
    let res = cloner.clone_tree(&src.to_string_lossy(), &inner.to_string_lossy());
    assert!(
        matches!(res, Err(SysError::PathTraversal(_))),
        "missing dst inside src: {res:?}"
    );
    assert!(!inner.exists());

    // A missing deeper destination is rejected and no intermediate directory appears.
    let deep = src.join("a/b");
    let res = cloner.clone_tree(&src.to_string_lossy(), &deep.to_string_lossy());
    assert!(
        matches!(res, Err(SysError::PathTraversal(_))),
        "deep dst inside src: {res:?}"
    );
    assert!(!src.join("a").exists());

    // An existing destination inside the source is rejected and stays empty.
    if let Err(e) = fs::create_dir_all(&inner) {
        panic!("mkdir sub failed: {e}");
    }
    let res = cloner.clone_tree(&src.to_string_lossy(), &inner.to_string_lossy());
    assert!(
        matches!(res, Err(SysError::PathTraversal(_))),
        "existing dst inside src: {res:?}"
    );
    assert!(!inner.join("data.txt").exists());
    assert!(!inner.join("sub").exists());

    // A source inside the destination is rejected.
    let res = cloner.clone_tree(&inner.to_string_lossy(), &src.to_string_lossy());
    assert!(
        matches!(res, Err(SysError::PathTraversal(_))),
        "src inside dst: {res:?}"
    );

    // Equal roots are rejected.
    let res = cloner.clone_tree(&src.to_string_lossy(), &src.to_string_lossy());
    assert!(
        matches!(res, Err(SysError::PathTraversal(_))),
        "src equals dst: {res:?}"
    );

    #[cfg(unix)]
    {
        // A symlinked alias of the source does not bypass the check.
        let alias_parent = unique_dir("clone-nest-alias");
        let alias = alias_parent.join("alias");
        if let Err(e) = std::os::unix::fs::symlink(&src, &alias) {
            panic!("symlink alias failed: {e}");
        }
        let via_alias = alias.join("real/copy");
        let res = cloner.clone_tree(&src.to_string_lossy(), &via_alias.to_string_lossy());
        assert!(
            matches!(res, Err(SysError::PathTraversal(_))),
            "dst through alias: {res:?}"
        );
        assert!(!src.join("real/copy").exists());
        let _ = fs::remove_dir_all(&alias_parent);
    }

    // A sibling destination outside the source still works.
    let dst = unique_dir("clone-nest-dst");
    if let Err(e) = cloner.clone_tree(&src.to_string_lossy(), &dst.to_string_lossy()) {
        panic!("clone_tree to sibling failed: {e}");
    }
    let copied = match fs::read(dst.join("data.txt")) {
        Ok(b) => b,
        Err(e) => panic!("read copied file failed: {e}"),
    };
    assert_eq!(copied, b"nested");
    assert!(dst.join("sub").is_dir());

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&dst);
}

#[test]
fn native_cow_clone_copies_safely_and_rejects_symlink_dst_and_fifo() {
    let src = unique_dir("clone-src");
    let dst = unique_dir("clone-dst");
    if let Err(e) = fs::create_dir_all(src.join("empty")) {
        panic!("mkdir empty failed: {e}");
    }
    if let Err(e) = fs::create_dir_all(src.join("sub")) {
        panic!("mkdir sub failed: {e}");
    }
    if let Err(e) = fs::write(src.join("sub/data.txt"), b"confined-copy") {
        panic!("write data.txt failed: {e}");
    }

    let cloner = NativeCowClone;
    if let Err(e) = cloner.clone_tree(&src.to_string_lossy(), &dst.to_string_lossy()) {
        panic!("clone_tree failed: {e}");
    }
    assert!(dst.join("empty").is_dir());
    let copied = match fs::read(dst.join("sub/data.txt")) {
        Ok(b) => b,
        Err(e) => panic!("read copied file failed: {e}"),
    };
    assert_eq!(copied, b"confined-copy");

    #[cfg(unix)]
    {
        let outside = unique_dir("clone-out");
        let secret = outside.join("secret.txt");
        if let Err(e) = fs::write(&secret, b"KEEP") {
            panic!("write secret failed: {e}");
        }

        // Symlinked destination root directory is rejected.
        let link_dst = unique_dir("clone-parent").join("link-dst");
        if let Err(e) = std::os::unix::fs::symlink(&outside, &link_dst) {
            panic!("symlink dst failed: {e}");
        }
        assert!(matches!(
            cloner.clone_tree(&src.to_string_lossy(), &link_dst.to_string_lossy()),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!outside.join("sub/data.txt").exists());
        if let Some(p) = link_dst.parent() {
            let _ = fs::remove_dir_all(p);
        }

        // Pre-existing symlink leaf file inside dst is rejected without overwriting target.
        let dst2 = unique_dir("clone-dst2");
        if let Err(e) = fs::create_dir_all(dst2.join("sub")) {
            panic!("mkdir dst2/sub failed: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&secret, dst2.join("sub/data.txt")) {
            panic!("symlink leaf failed: {e}");
        }
        assert!(matches!(
            cloner.clone_tree(&src.to_string_lossy(), &dst2.to_string_lossy()),
            Err(SysError::PathTraversal(_))
        ));
        let kept = match fs::read(&secret) {
            Ok(b) => b,
            Err(e) => panic!("read secret failed: {e}"),
        };
        assert_eq!(kept, b"KEEP");
        let _ = fs::remove_dir_all(&dst2);

        // FIFO inside source is rejected without hanging.
        let fifo_src = unique_dir("clone-fifo");
        let fifo = fifo_src.join("pipe");
        let dst3 = unique_dir("clone-dst3");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if let Ok(st) = status
            && st.success()
        {
            let started = std::time::Instant::now();
            let res = cloner.clone_tree(&fifo_src.to_string_lossy(), &dst3.to_string_lossy());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(matches!(res, Err(SysError::PathTraversal(_))));
        }
        let _ = fs::remove_dir_all(&fifo_src);
        let _ = fs::remove_dir_all(&dst3);
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&dst);
}

#[cfg(unix)]
#[test]
fn advisory_file_lock_rejects_symlink_lock_path() {
    let dir = unique_dir("lock");
    let target = dir.join("real.lock");
    let link = dir.join("link.lock");
    if let Err(e) = fs::write(&target, b"") {
        panic!("write target lock failed: {e}");
    }
    if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
        panic!("symlink lock failed: {e}");
    }
    let locker = AdvisoryFileLock::new();
    assert!(matches!(
        locker.try_lock_exclusive(&link.to_string_lossy()),
        Err(SysError::PathTraversal(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deep_sys_libexec_fs_tar_lock_and_coalesce_hardening() {
    use srx_sys::{
        AdvisoryFileLock, ConfinedDir, DefaultEventCoalescer, EventCoalescer, FileLock,
        MAX_COALESCE_PENDING_PATHS, NativeFs, OsFs, resolve_helper_bin_from,
    };
    use std::path::Path;

    // 1. libexec rejects leading '-', trailing '.', reserved names, relative SRX_LIBEXEC_DIR, and relative PATH.
    for bad in ["-flag", "srxd.", "con", "nul.exe"] {
        assert_eq!(resolve_helper_bin_from(bad, None, None, None), None);
    }
    assert_eq!(
        resolve_helper_bin_from("srxd", None, Some(Path::new("rel/libexec")), None),
        None
    );
    assert_eq!(
        resolve_helper_bin_from("srxd", None, None, Some(std::ffi::OsStr::new("."))),
        None
    );

    #[cfg(unix)]
    {
        use srx_sys::platform_bin_name;
        use std::os::unix::fs::PermissionsExt;

        let base = unique_dir("libexec-deep");
        let ww_path = base.join("ww");
        fs::create_dir_all(&ww_path).unwrap_or_else(|e| panic!("mkdir ww: {e}"));
        let ww_bin = ww_path.join(platform_bin_name("srxd"));
        fs::write(&ww_bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write ww_bin: {e}"));
        fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod ww_bin: {e}"));
        fs::set_permissions(&ww_path, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod ww_path: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", None, None, Some(ww_path.as_os_str())),
            None
        );

        let suid_dir = base.join("suid");
        fs::create_dir_all(&suid_dir).unwrap_or_else(|e| panic!("mkdir suid: {e}"));
        let suid_bin = suid_dir.join(platform_bin_name("srxd"));
        fs::write(&suid_bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write suid_bin: {e}"));
        if fs::set_permissions(&suid_bin, fs::Permissions::from_mode(0o4755)).is_ok()
            && fs::metadata(&suid_bin)
                .map(|m| (m.permissions().mode() & 0o4000) != 0)
                .unwrap_or(false)
        {
            assert_eq!(
                resolve_helper_bin_from("srxd", None, Some(&suid_dir), None),
                None
            );
        }

        let prefix = base.join("prefix");
        let real_libexec = base.join("real-libexec");
        fs::create_dir_all(prefix.join("bin")).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
        fs::create_dir_all(real_libexec.join("sharbh"))
            .unwrap_or_else(|e| panic!("mkdir real-libexec: {e}"));
        let exe = prefix.join("bin/srx");
        fs::write(&exe, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write exe: {e}"));
        let target_bin = real_libexec.join("sharbh/srxd");
        fs::write(&target_bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write target_bin: {e}"));
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod target_bin: {e}"));
        std::os::unix::fs::symlink(&real_libexec, prefix.join("libexec"))
            .unwrap_or_else(|e| panic!("symlink libexec: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", Some(&exe), None, None),
            None
        );
        let _ = fs::remove_dir_all(&base);
    }

    // 2. NativeFs rejects ADS colon, invisible chars, trailing dot/space, reserved names, and overwriting a dir.
    let fs_root = unique_dir("fs-deep");
    let confined = ConfinedDir::open(&fs_root).unwrap_or_else(|e| panic!("open root: {e}"));
    let fs_impl = NativeFs;
    for bad in [
        "a:stream",
        "dir/\u{200B}file.txt",
        "dir/file.",
        "dir/ file.txt",
        "dir/con.txt",
    ] {
        assert!(
            matches!(
                fs_impl.write_atomic_under(&confined, bad, b"x"),
                Err(SysError::PathTraversal(_))
            ),
            "expected PathTraversal for {bad:?}"
        );
    }
    fs::create_dir_all(fs_root.join("adir")).unwrap_or_else(|e| panic!("mkdir adir: {e}"));
    assert!(matches!(
        fs_impl.write_atomic_under(&confined, "adir", b"x"),
        Err(SysError::PathTraversal(_)) | Err(SysError::Io(_))
    ));
    let _ = fs::remove_dir_all(&fs_root);

    // 3. Tar extract rejects BiDi/invisible, trailing dot/space, reserved names, dup PAX path=, trailing '/' on file, and FIFO archive.
    let tar_dst = unique_dir("tar-deep-dst");
    let mk_entry = |name: &str, typeflag: u8, payload: &[u8], with_eof: bool| {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[0..nb.len()].copy_from_slice(nb);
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
        if with_eof {
            out.resize(out.len() + 1024, 0);
        }
        out
    };
    for bad in [
        "a\u{200B}b.txt",
        "dir/file.",
        "dir/ file.txt",
        "nul.txt",
        "dir/file.txt/",
    ] {
        let tar = mk_entry(bad, b'0', b"x", true);
        assert!(
            matches!(
                DeterministicTarArchive::extract_safe_bytes(&tar, &tar_dst),
                Err(SysError::PathTraversal(_))
            ),
            "expected PathTraversal for tar entry {bad:?}"
        );
    }
    let mut dup_pax = mk_entry("PaxHeaders.0/dup", b'x', b"10 path=a\n10 path=b\n", false);
    dup_pax.extend_from_slice(&mk_entry("a", b'0', b"x", true));
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&dup_pax, &tar_dst),
        Err(SysError::PathTraversal(_))
    ));

    #[cfg(unix)]
    {
        let fifo_dir = unique_dir("tar-lock-fifo");
        let fifo_tar = fifo_dir.join("in.tar");
        let st1 = std::process::Command::new("mkfifo").arg(&fifo_tar).status();
        if let Ok(s) = st1
            && s.success()
        {
            let started = std::time::Instant::now();
            let res = DeterministicTarArchive
                .extract_safe(&fifo_tar.to_string_lossy(), &tar_dst.to_string_lossy());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(matches!(res, Err(SysError::PathTraversal(_))));
        }
        let fifo_lock = fifo_dir.join("test.lock");
        let st2 = std::process::Command::new("mkfifo")
            .arg(&fifo_lock)
            .status();
        if let Ok(s) = st2
            && s.success()
        {
            let started = std::time::Instant::now();
            let locker = AdvisoryFileLock::new();
            let res = locker.try_lock_exclusive(&fifo_lock.to_string_lossy());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(matches!(res, Err(SysError::PathTraversal(_))));
        }
        let _ = fs::remove_dir_all(&fifo_dir);
    }
    let _ = fs::remove_dir_all(&tar_dst);

    // 4. AdvisoryFileLock rejects empty/control/BiDi lock paths.
    let locker = AdvisoryFileLock::new();
    for bad in ["", "bad\n.lock", "bad\u{202E}.lock"] {
        assert!(matches!(
            locker.try_lock_exclusive(bad),
            Err(SysError::PathTraversal(_))
        ));
    }

    // 5. DefaultEventCoalescer clamps negative window_ns and flushes at MAX_COALESCE_PENDING_PATHS.
    let mut neg = DefaultEventCoalescer::new(-5);
    assert_eq!(neg.push_path("a".to_owned(), 100), vec!["a".to_owned()]);

    let mut bounded = DefaultEventCoalescer::new(i64::MAX);
    let mut flushed = Vec::new();
    for i in 0..MAX_COALESCE_PENDING_PATHS {
        let out = bounded.push_path(format!("p-{i}"), 1);
        if !out.is_empty() {
            flushed = out;
        }
    }
    assert_eq!(flushed.len(), MAX_COALESCE_PENDING_PATHS);
}

#[test]
fn sys_pass2_ancestors_openat_libexec_desktop_tar_and_lock_hardening() {
    use srx_sys::{
        ensure_clean_dir, is_denied_ro_path, is_safe_helper_file, open_new_private_file,
    };
    use std::path::Path;

    // 1. ensure_clean_dir rejects creating nested dirs through a symlinked ancestor.
    #[cfg(unix)]
    {
        let root = unique_dir("ens-sym");
        let real_outside = root.join("outside");
        let sym_mid = root.join("sym-mid");
        fs::create_dir_all(&real_outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        std::os::unix::fs::symlink(&real_outside, &sym_mid)
            .unwrap_or_else(|e| panic!("symlink sym-mid: {e}"));
        let escape_dir = sym_mid.join("nested").join("child");
        assert!(matches!(
            ensure_clean_dir(&escape_dir, "nested"),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!real_outside.join("nested").exists());
        let _ = fs::remove_dir_all(&root);
    }

    // 2. open_new_private_file creates 0600 file, rejects existing file and symlink parent.
    let priv_dir = unique_dir("priv-openat");
    let priv_file = priv_dir.join("secret.bin");
    let created =
        open_new_private_file(&priv_file, "secret").unwrap_or_else(|e| panic!("create priv: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = created
            .metadata()
            .unwrap_or_else(|e| panic!("stat priv: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    drop(created);
    assert!(open_new_private_file(&priv_file, "secret").is_err());
    #[cfg(unix)]
    {
        let sym_parent = priv_dir.join("sym-parent");
        let target_dir = priv_dir.join("real-parent");
        fs::create_dir_all(&target_dir).unwrap_or_else(|e| panic!("mkdir target: {e}"));
        std::os::unix::fs::symlink(&target_dir, &sym_parent)
            .unwrap_or_else(|e| panic!("symlink parent: {e}"));
        assert!(matches!(
            open_new_private_file(&sym_parent.join("new.bin"), "secret"),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!target_dir.join("new.bin").exists());
    }
    let _ = fs::remove_dir_all(&priv_dir);

    // 3. is_safe_helper_file rejects traversal, U+3164/U+FFF9, and world-writable parent dir.
    let helper_root = unique_dir("helper-safe");
    assert!(!is_safe_helper_file(Path::new("../srxd")));
    assert!(!is_safe_helper_file(Path::new("srx\u{3164}d")));
    assert!(!is_safe_helper_file(Path::new("srx\u{FFF9}d")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ww_dir = helper_root.join("ww");
        fs::create_dir_all(&ww_dir).unwrap_or_else(|e| panic!("mkdir ww: {e}"));
        let bin = ww_dir.join("srxd");
        fs::write(&bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write bin: {e}"));
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod bin: {e}"));
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod ww: {e}"));
        assert!(!is_safe_helper_file(&bin));
    }
    let _ = fs::remove_dir_all(&helper_root);

    // 4. AdvisoryFileLock rejects U+FFF9 and symlinked grandparent ancestor.
    let locker = AdvisoryFileLock::new();
    assert!(matches!(
        locker.try_lock_exclusive("bad\u{FFF9}.lock"),
        Err(SysError::PathTraversal(_))
    ));
    #[cfg(unix)]
    {
        let lroot = unique_dir("lock-anc");
        let outside = lroot.join("outside");
        let sym = lroot.join("sym");
        fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        std::os::unix::fs::symlink(&outside, &sym).unwrap_or_else(|e| panic!("symlink: {e}"));
        let deep_lock = sym.join("sub").join("a.lock");
        assert!(matches!(
            locker.try_lock_exclusive(&deep_lock.to_string_lossy()),
            Err(SysError::PathTraversal(_))
        ));
        assert!(!outside.join("sub").exists());
        let _ = fs::remove_dir_all(&lroot);
    }

    // 5. Tar write/extract reject traversal and invisible chars without creating dst.
    let src_dir = unique_dir("tar-src");
    fs::write(src_dir.join("ok.txt"), b"ok").unwrap_or_else(|e| panic!("write ok: {e}"));
    for bad_dst in ["../escape.tar", "bad\u{3164}.tar"] {
        assert!(matches!(
            DeterministicTarArchive.write_deterministic(&src_dir.to_string_lossy(), bad_dst),
            Err(SysError::PathTraversal(_))
        ));
    }
    let bad_extract = src_dir.join("bad\u{202E}dir");
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&[0u8; 1024], &bad_extract),
        Err(SysError::PathTraversal(_))
    ));
    assert!(!bad_extract.exists());
    assert!(matches!(
        DeterministicTarArchive::extract_safe_bytes(&[0u8; 1024], Path::new("../tar-escape")),
        Err(SysError::PathTraversal(_))
    ));
    let _ = fs::remove_dir_all(&src_dir);

    // 6. is_denied_ro_path rejects leading-whitespace secret names.
    for bad in [" .env", " .git/config", " .ssh/id_rsa"] {
        assert!(is_denied_ro_path(bad), "expected denied: {bad:?}");
    }
}

#[cfg(feature = "desktop")]
#[test]
fn desktop_pass2_reserved_names_symlink_root_sensitive_paths_and_browser_urls() {
    use srx_sys::desktop::ExternalLauncher;

    let root = unique_dir("desktop-pass2");
    for bad_rel in [
        "src/CONIN$.txt",
        "src/CONOUT$.txt",
        " src/a.rs",
        "src/ a.rs",
        ".envrc",
        ".pgpass",
        "credentials.json",
        "auth.p8",
        "login.keychain-db",
        ".env.",
        " .env",
    ] {
        assert!(
            ExternalLauncher::editor_command("zed", &root, bad_rel).is_err(),
            "expected editor_command denial for {bad_rel:?}"
        );
    }

    #[cfg(unix)]
    {
        let sym_root = root.join("sym-ws");
        let real_ws = root.join("real-ws");
        fs::create_dir_all(&real_ws).unwrap_or_else(|e| panic!("mkdir real-ws: {e}"));
        std::os::unix::fs::symlink(&real_ws, &sym_root)
            .unwrap_or_else(|e| panic!("symlink sym-ws: {e}"));
        assert!(matches!(
            ExternalLauncher::editor_command("zed", &sym_root, "src/lib.rs"),
            Err(SysError::PathTraversal(_))
        ));
    }
    let _ = fs::remove_dir_all(&root);

    let long_label = format!("http://{}.localhost/", "a".repeat(64));
    for bad_url in [
        "http://localhost:08080",
        "http://[::1]:05000",
        "http://localhost/\u{00A0}x",
        "http://localhost/%00",
        long_label.as_str(),
    ] {
        assert!(
            ExternalLauncher::system_browser_command(bad_url, true).is_err(),
            "expected system_browser_command airgap denial for {bad_url:?}"
        );
        assert!(
            ExternalLauncher::system_browser_command(bad_url, false).is_err(),
            "expected system_browser_command denial for {bad_url:?}"
        );
    }
}
