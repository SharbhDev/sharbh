/// Returns `true` when jumping a peg from `src` to `dst` over an adjacent peg on a 5x5 bitmask board is legal.
pub fn is_valid_peg_jump(board: u32, src: (usize, usize), dst: (usize, usize)) -> bool {
    if src.0 >= 5 || src.1 >= 5 || dst.0 >= 5 || dst.1 >= 5 {
        return false;
    }
    let orth = (src.0.abs_diff(dst.0) == 2 && src.1 == dst.1)
        || (src.0 == dst.0 && src.1.abs_diff(dst.1) == 2);
    if !orth {
        return false;
    }
    let has = |x: usize, y: usize| (board & (1u32 << (y * 5 + x))) != 0;
    let mid = ((src.0 + dst.0) / 2, (src.1 + dst.1) / 2);
    has(src.0, src.1) && has(mid.0, mid.1) && !has(dst.0, dst.1)
}

#[cfg(test)]
mod tests {
    use super::is_valid_peg_jump;

    #[test]
    fn validates_orthogonal_peg_solitaire_jump_fail_closed() {
        let bit = |x: usize, y: usize| 1u32 << (y * 5 + x);
        let board = bit(2, 1) | bit(3, 1);
        assert!(is_valid_peg_jump(board, (3, 1), (1, 1)));
        assert!(!is_valid_peg_jump(board, (3, 1), (2, 1)));
        assert!(!is_valid_peg_jump(board, (3, 1), (1, 2)));
        assert!(!is_valid_peg_jump(board, (3, 1), (5, 1)));
        assert!(!is_valid_peg_jump(board | bit(1, 1), (3, 1), (1, 1)));
    }
}

fn main() {}
