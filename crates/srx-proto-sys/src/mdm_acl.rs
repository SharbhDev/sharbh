//! Cross-platform Windows `SYSTEM`/`Administrators` owner SID and DACL evaluator (`OrgMdm`).

use crate::SysIpcError;

/// Maximum ACE entries inspected inside one Windows DACL before failing closed.
pub const MAX_WINDOWS_ACL_ENTRIES: usize = 1024;
/// Minimum byte length of a valid binary Windows SID (Revision + SubAuthorityCount + 6-byte Authority).
pub const MIN_WINDOWS_SID_BYTES: usize = 8;
/// Maximum byte length of a Windows security identifier (`SECURITY_MAX_SID_SIZE`).
pub const MAX_WINDOWS_SID_BYTES: usize = 68;

/// Well-known binary SID for `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
pub const WINDOWS_SID_LOCAL_SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// Well-known binary SID for `BUILTIN\Administrators` (`S-1-5-32-544`).
pub const WINDOWS_SID_BUILTIN_ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// Access mask bits that permit writing, deleting, modifying ACL/ownership state,
/// or requesting elevated/SACL access.
pub const WINDOWS_WRITE_ACCESS_MASK: u32 = 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000 // GENERIC_WRITE
    | 0x0200_0000 // MAXIMUM_ALLOWED
    | 0x0100_0000 // ACCESS_SYSTEM_SECURITY
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0001_0000 // DELETE
    | 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010 // FILE_WRITE_EA
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0100; // FILE_WRITE_ATTRIBUTES

/// Parsed Windows Access Control Entry used for pure-Rust policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAceEntry {
    pub is_allow: bool,
    pub access_mask: u32,
    pub sid: Vec<u8>,
}

/// Snapshot of a Windows file or directory owner SID and DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAclSnapshot {
    pub owner_sid: Vec<u8>,
    pub dacl_present: bool,
    pub dacl_is_null: bool,
    pub aces: Vec<WindowsAceEntry>,
}

fn is_well_formed_windows_sid(sid: &[u8]) -> bool {
    if sid.len() < MIN_WINDOWS_SID_BYTES || sid.len() > MAX_WINDOWS_SID_BYTES {
        return false;
    }
    if sid[0] != 1 {
        return false;
    }
    let expected_len = MIN_WINDOWS_SID_BYTES + 4 * usize::from(sid[1]);
    sid.len() == expected_len
}

/// Returns `true` strictly for `SYSTEM` (`S-1-5-18`) or `BUILTIN\Administrators` (`S-1-5-32-544`).
pub fn is_trusted_windows_admin_sid(sid: &[u8]) -> bool {
    sid == WINDOWS_SID_LOCAL_SYSTEM || sid == WINDOWS_SID_BUILTIN_ADMINS
}

/// Validates that a Windows object is owned by `SYSTEM` or `BUILTIN\Administrators`
/// and that its DACL grants no write, delete, or ACL-modification rights to any other SID.
pub fn validate_windows_admin_acl(snapshot: &WindowsAclSnapshot) -> Result<(), SysIpcError> {
    if !is_well_formed_windows_sid(&snapshot.owner_sid)
        || !is_trusted_windows_admin_sid(&snapshot.owner_sid)
    {
        return Err(SysIpcError::InsecureWindowsAcl(
            "owner SID is neither SYSTEM nor BUILTIN\\Administrators".to_owned(),
        ));
    }
    if !snapshot.dacl_present || snapshot.dacl_is_null {
        return Err(SysIpcError::InsecureWindowsAcl(
            "missing or NULL DACL grants unrestricted access".to_owned(),
        ));
    }
    if snapshot.aces.len() > MAX_WINDOWS_ACL_ENTRIES {
        return Err(SysIpcError::InsecureWindowsAcl(
            "DACL entry count exceeds limit".to_owned(),
        ));
    }
    for ace in &snapshot.aces {
        if !is_well_formed_windows_sid(&ace.sid) {
            return Err(SysIpcError::InsecureWindowsAcl(
                "DACL contains malformed or oversized binary SID".to_owned(),
            ));
        }
        if ace.is_allow
            && (ace.access_mask & WINDOWS_WRITE_ACCESS_MASK) != 0
            && !is_trusted_windows_admin_sid(&ace.sid)
        {
            return Err(SysIpcError::InsecureWindowsAcl(
                "DACL grants write, delete, or ACL-modification rights to non-admin principal"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS_SID: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0]; // S-1-5-32-545
    const EVERYONE_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]; // S-1-1-0
    const FILE_GENERIC_READ: u32 = 0x0012_0089;

    #[test]
    fn accepts_system_owner_with_admin_write_and_users_read() {
        let snap = WindowsAclSnapshot {
            owner_sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
            dacl_present: true,
            dacl_is_null: false,
            aces: vec![
                WindowsAceEntry {
                    is_allow: true,
                    access_mask: 0x1000_0000,
                    sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
                },
                WindowsAceEntry {
                    is_allow: true,
                    access_mask: 0x1000_0000,
                    sid: WINDOWS_SID_BUILTIN_ADMINS.to_vec(),
                },
                WindowsAceEntry {
                    is_allow: true,
                    access_mask: FILE_GENERIC_READ,
                    sid: USERS_SID.to_vec(),
                },
            ],
        };
        assert!(validate_windows_admin_acl(&snap).is_ok());
    }

    #[test]
    fn accepts_builtin_admins_owner_with_deny_ace_for_non_admin() {
        let snap = WindowsAclSnapshot {
            owner_sid: WINDOWS_SID_BUILTIN_ADMINS.to_vec(),
            dacl_present: true,
            dacl_is_null: false,
            aces: vec![
                WindowsAceEntry {
                    is_allow: false,
                    access_mask: 0x1000_0000,
                    sid: EVERYONE_SID.to_vec(),
                },
                WindowsAceEntry {
                    is_allow: true,
                    access_mask: 0x1000_0000,
                    sid: WINDOWS_SID_BUILTIN_ADMINS.to_vec(),
                },
            ],
        };
        assert!(validate_windows_admin_acl(&snap).is_ok());
    }

    #[test]
    fn rejects_non_admin_owner_sids() {
        let domain_user_sid = vec![
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 232, 3, 0, 0,
        ];
        for owner in [
            vec![],
            EVERYONE_SID.to_vec(),
            USERS_SID.to_vec(),
            domain_user_sid,
        ] {
            let snap = WindowsAclSnapshot {
                owner_sid: owner,
                dacl_present: true,
                dacl_is_null: false,
                aces: vec![],
            };
            assert!(matches!(
                validate_windows_admin_acl(&snap),
                Err(SysIpcError::InsecureWindowsAcl(_))
            ));
        }
    }

    #[test]
    fn rejects_missing_or_null_dacl() {
        for (dacl_present, dacl_is_null) in [(false, false), (true, true)] {
            let snap = WindowsAclSnapshot {
                owner_sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
                dacl_present,
                dacl_is_null,
                aces: vec![],
            };
            assert!(matches!(
                validate_windows_admin_acl(&snap),
                Err(SysIpcError::InsecureWindowsAcl(_))
            ));
        }
    }

    #[test]
    fn rejects_every_write_delete_or_acl_mask_bit_for_non_admin() {
        let bits = [
            0x1000_0000u32, // GENERIC_ALL
            0x4000_0000,    // GENERIC_WRITE
            0x0200_0000,    // MAXIMUM_ALLOWED
            0x0100_0000,    // ACCESS_SYSTEM_SECURITY
            0x0004_0000,    // WRITE_DAC
            0x0008_0000,    // WRITE_OWNER
            0x0001_0000,    // DELETE
            0x0002,         // FILE_WRITE_DATA
            0x0004,         // FILE_APPEND_DATA
            0x0010,         // FILE_WRITE_EA
            0x0040,         // FILE_DELETE_CHILD
            0x0100,         // FILE_WRITE_ATTRIBUTES
        ];
        for mask in bits {
            let snap = WindowsAclSnapshot {
                owner_sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
                dacl_present: true,
                dacl_is_null: false,
                aces: vec![WindowsAceEntry {
                    is_allow: true,
                    access_mask: mask,
                    sid: USERS_SID.to_vec(),
                }],
            };
            assert!(
                matches!(
                    validate_windows_admin_acl(&snap),
                    Err(SysIpcError::InsecureWindowsAcl(_))
                ),
                "expected rejection for mask {mask:#x}"
            );
        }
    }

    #[test]
    fn rejects_malformed_or_oversized_ace_sids() {
        for bad_sid in [
            vec![],
            vec![1, 0, 0, 0],
            vec![2, 0, 0, 0, 0, 0, 0, 5],
            vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
            vec![1; MAX_WINDOWS_SID_BYTES + 1],
        ] {
            let snap = WindowsAclSnapshot {
                owner_sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
                dacl_present: true,
                dacl_is_null: false,
                aces: vec![WindowsAceEntry {
                    is_allow: true,
                    access_mask: FILE_GENERIC_READ,
                    sid: bad_sid,
                }],
            };
            assert!(matches!(
                validate_windows_admin_acl(&snap),
                Err(SysIpcError::InsecureWindowsAcl(_))
            ));
        }
    }

    #[test]
    fn rejects_oversized_dacl_entry_count() {
        let aces = vec![
            WindowsAceEntry {
                is_allow: true,
                access_mask: FILE_GENERIC_READ,
                sid: USERS_SID.to_vec(),
            };
            MAX_WINDOWS_ACL_ENTRIES + 1
        ];
        let snap = WindowsAclSnapshot {
            owner_sid: WINDOWS_SID_LOCAL_SYSTEM.to_vec(),
            dacl_present: true,
            dacl_is_null: false,
            aces,
        };
        assert!(matches!(
            validate_windows_admin_acl(&snap),
            Err(SysIpcError::InsecureWindowsAcl(_))
        ));
    }
}
