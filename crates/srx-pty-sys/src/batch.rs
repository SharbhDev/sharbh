//! Windows `.cmd`, `.bat`, and `cmd.exe` argument validation (CVE-2024-24576).

use crate::PtySysError;

const fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Rejects arguments containing CVE-2024-24576 shell metacharacters or control chars for batch programs.
pub fn validate_windows_batch_args(program: &str, args: &[String]) -> Result<(), PtySysError> {
    if program.trim().is_empty()
        || program
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(PtySysError::UnsafeBatchArgument(program.to_owned()));
    }
    let unquoted = program.trim().trim_matches(['"', '\'']);
    let basename_raw = unquoted.rsplit(['\\', '/']).next().unwrap_or(unquoted);
    // Strip NTFS Alternate Data Stream suffixes (e.g. `run.cmd::$DATA` or `run.bat:stream`).
    let without_ads = basename_raw.split(':').next().unwrap_or(basename_raw);
    let normalized = without_ads
        .trim_end_matches([' ', '.'])
        .to_ascii_lowercase();
    let is_batch = normalized.ends_with(".cmd")
        || normalized.ends_with(".bat")
        || normalized.ends_with(".btm")
        || normalized == "cmd"
        || normalized == "cmd.exe"
        || normalized == "command"
        || normalized == "command.com";
    if !is_batch {
        return Ok(());
    }
    for arg in args {
        if arg
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
            || arg.ends_with('\\')
            || arg.contains(['"', '%', '&', '|', '<', '>', '^', '!', '(', ')', ';', '`'])
        {
            return Err(PtySysError::UnsafeBatchArgument(arg.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_windows_batch_args;

    #[test]
    fn blocks_ads_quoted_batch_paths_controls_invisibles_and_trailing_backslash() {
        assert!(validate_windows_batch_args("run.cmd::$DATA", &["a&b".to_owned()]).is_err());
        assert!(
            validate_windows_batch_args("C:\\tmp\\run.bat:stream", &["%PATH%".to_owned()]).is_err()
        );
        assert!(validate_windows_batch_args("\"run.cmd\"", &["a|b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("command", &["a&b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("run.cmd", &["arg\\".to_owned()]).is_err());
        assert!(validate_windows_batch_args("run.cmd", &["a\u{202E}b".to_owned()]).is_err());
        assert!(validate_windows_batch_args("run\u{200B}.cmd", &[]).is_err());
        assert!(validate_windows_batch_args("run.cmd", &["safe-arg".to_owned()]).is_ok());
    }
}
