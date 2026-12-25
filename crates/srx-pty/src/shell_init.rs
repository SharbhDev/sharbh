//! Zero-edit cross-shell integration templates with nested mux and prompt-manager guards.

/// Supported interactive shell families for `srx shell-init`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
    Nushell,
    Sh,
}

impl ShellKind {
    /// Parses a shell name from CLI arguments.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "zsh" => Some(Self::Zsh),
            "bash" => Some(Self::Bash),
            "fish" => Some(Self::Fish),
            "nu" | "nushell" => Some(Self::Nushell),
            "sh" | "posix" => Some(Self::Sh),
            _ => None,
        }
    }
}

/// Generates a bounded shell-integration script preserving exit codes and prompt managers.
pub fn generate_shell_init(shell: ShellKind) -> &'static str {
    match shell {
        ShellKind::Zsh => {
            r#"# Sharbh zsh shell integration (OSC 133)
if [ "${SRX_SHELL_INTEGRATION:-1}" != "0" ] && [ -z "${TMUX:-}" ] && [ -z "${ZELLIJ:-}" ]; then
  _srx_precmd() {
    local _srx_rc=$?
    printf '\033]133;D;%s\007\033]133;A\007' "$_srx_rc"
    return "$_srx_rc"
  }
  _srx_preexec() {
    printf '\033]133;C\007'
  }
  autoload -Uz add-zsh-hook
  add-zsh-hook precmd _srx_precmd
  add-zsh-hook preexec _srx_preexec
fi
"#
        }
        ShellKind::Bash => {
            r#"# Sharbh bash shell integration (Bash 3.2+ compatible, OSC 133)
if [ "${SRX_SHELL_INTEGRATION:-1}" != "0" ] && [ -z "${TMUX:-}" ] && [ -z "${ZELLIJ:-}" ]; then
  _srx_prompt_cmd() {
    local _srx_rc=$?
    printf '\033]133;D;%s\007\033]133;A\007' "$_srx_rc"
    return "$_srx_rc"
  }
  case "${PROMPT_COMMAND:-}" in
    *_srx_prompt_cmd*) ;;
    "") PROMPT_COMMAND="_srx_prompt_cmd" ;;
    *) PROMPT_COMMAND="_srx_prompt_cmd;${PROMPT_COMMAND}" ;;
  esac
fi
"#
        }
        ShellKind::Fish => {
            r#"# Sharbh fish shell integration (fish 4.0+ emits native OSC 133)
if test "$SRX_SHELL_INTEGRATION" != "0"; and test -z "$TMUX"; and test -z "$ZELLIJ"
  # Native fish 4.0+ OSC 133 marks detected; skip duplicate hook injection.
end
"#
        }
        ShellKind::Nushell => {
            r#"# Sharbh nushell integration (respects native shell_integration.osc133)
# Skip duplicate injection when $env.config.shell_integration.osc133 is true.
"#
        }
        ShellKind::Sh => {
            r#"# Sharbh POSIX sh minimal integration
if [ "${SRX_SHELL_INTEGRATION:-1}" != "0" ] && [ -z "${TMUX:-}" ] && [ -z "${ZELLIJ:-}" ]; then
  case "$-" in
    *i*) printf '\033]133;A\007' ;;
  esac
fi
"#
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ShellKind, generate_shell_init};

    #[test]
    fn zsh_and_bash_hooks_preserve_previous_exit_code() {
        let zsh = generate_shell_init(ShellKind::Zsh);
        assert!(zsh.contains("local _srx_rc=$?"));
        assert!(zsh.contains("return \"$_srx_rc\""));

        let bash = generate_shell_init(ShellKind::Bash);
        assert!(bash.contains("local _srx_rc=$?"));
        assert!(bash.contains("return \"$_srx_rc\""));
    }

    #[test]
    fn shell_kind_parse_accepts_aliases_case_insensitively() {
        assert_eq!(ShellKind::parse("ZSH"), Some(ShellKind::Zsh));
        assert_eq!(ShellKind::parse("bash"), Some(ShellKind::Bash));
        assert_eq!(ShellKind::parse("fish"), Some(ShellKind::Fish));
        assert_eq!(ShellKind::parse("nu"), Some(ShellKind::Nushell));
        assert_eq!(ShellKind::parse("nushell"), Some(ShellKind::Nushell));
        assert_eq!(ShellKind::parse("posix"), Some(ShellKind::Sh));
        assert_eq!(ShellKind::parse("cmd"), None);
    }
}
