/// Returns `true` when `a` and `b` are distinct in-bounds indices with equal symbol IDs.
pub fn check_pair_match(symbols: &[u8], a: usize, b: usize) -> bool {
    a != b && matches!((symbols.get(a), symbols.get(b)), (Some(x), Some(y)) if x == y)
}

#[cfg(test)]
mod tests {
    use super::check_pair_match;

    #[test]
    fn validates_distinct_in_bounds_matching_symbol_pair() {
        let syms = [2, 5, 2, 7];
        assert!(check_pair_match(&syms, 0, 2));
        assert!(!check_pair_match(&syms, 0, 0));
        assert!(!check_pair_match(&syms, 0, 1));
        assert!(!check_pair_match(&syms, 0, 4));
    }
}

fn main() {}
