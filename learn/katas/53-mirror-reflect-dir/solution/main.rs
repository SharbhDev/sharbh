/// Reflects a beam direction (`0=E, 1=S, 2=W, 3=N`) off a mirror (`0=none, 1='/', 2='\\'`).
/// Returns `None` fail-closed when `dir > 3` or `mirror > 2`.
pub fn reflect_beam(dir: u8, mirror: u8) -> Option<u8> {
    if dir > 3 {
        return None;
    }
    match mirror {
        0 => Some(dir),
        1 => Some(dir ^ 3),
        2 => Some(dir ^ 1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::reflect_beam;

    #[test]
    fn reflects_beam_off_slash_and_backslash_mirrors_fail_closed() {
        assert_eq!(reflect_beam(0, 0), Some(0));
        assert_eq!(reflect_beam(0, 1), Some(3));
        assert_eq!(reflect_beam(0, 2), Some(1));
        assert_eq!(reflect_beam(1, 2), Some(0));
        assert_eq!(reflect_beam(2, 1), Some(1));
        assert_eq!(reflect_beam(4, 1), None);
        assert_eq!(reflect_beam(0, 3), None);
    }
}

fn main() {}
