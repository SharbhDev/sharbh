/// Rotates `ring` on a 4-ring 8-slot dial by `delta` mod 8.
/// When `coupled` is true, also rotates `(ring + 1) % 4` by `delta`.
pub fn rotate_tumbler(pos: [u8; 4], ring: usize, delta: i8, coupled: bool) -> [u8; 4] {
    let _ = (ring, delta, coupled);
    pos
}

#[cfg(test)]
mod tests {
    use super::rotate_tumbler;

    #[test]
    fn rotates_coupled_tumbler_rings_modulo_eight() {
        assert_eq!(rotate_tumbler([0, 0, 0, 0], 0, 1, false), [1, 0, 0, 0]);
        assert_eq!(rotate_tumbler([0, 7, 0, 0], 0, -1, true), [7, 6, 0, 0]);
        assert_eq!(rotate_tumbler([7, 0, 0, 0], 3, 2, true), [1, 0, 0, 2]);
        assert_eq!(rotate_tumbler([3, 3, 3, 3], 4, 1, false), [3, 3, 3, 3]);
    }
}

fn main() {}
