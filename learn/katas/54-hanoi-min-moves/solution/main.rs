/// Returns the minimum number of moves required to solve a Tower of Hanoi with `disks` disks.
/// Returns `0` when `disks == 0`, and saturates at `u64::MAX` when `disks >= 64`.
pub fn min_hanoi_moves(disks: u32) -> u64 {
    if disks == 0 {
        return 0;
    }
    1u64.checked_shl(disks).map_or(u64::MAX, |v| v - 1)
}

#[cfg(test)]
mod tests {
    use super::min_hanoi_moves;

    #[test]
    fn computes_minimum_hanoi_moves_without_overflow() {
        assert_eq!(min_hanoi_moves(0), 0);
        assert_eq!(min_hanoi_moves(1), 1);
        assert_eq!(min_hanoi_moves(3), 7);
        assert_eq!(min_hanoi_moves(4), 15);
        assert_eq!(min_hanoi_moves(10), 1023);
        assert_eq!(min_hanoi_moves(64), u64::MAX);
    }
}

fn main() {}
