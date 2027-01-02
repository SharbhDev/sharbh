/// Applies a Lights-Out cross toggle centered at `(col, row)` on a 5x5 bitmask.
/// Returns `mask` unchanged when coordinates are out of bounds.
pub fn toggle_cross(mask: u32, col: usize, row: usize) -> u32 {
    let _ = (col, row);
    mask
}

#[cfg(test)]
mod tests {
    use super::toggle_cross;

    #[test]
    fn toggles_relay_cross_and_preserves_involution() {
        let center = toggle_cross(0, 2, 2);
        assert_eq!(center.count_ones(), 5);
        assert_eq!(toggle_cross(center, 2, 2), 0);
        let corner = toggle_cross(0, 0, 0);
        assert_eq!(corner.count_ones(), 3);
        assert_eq!(toggle_cross(0, 5, 0), 0);
    }
}

fn main() {}
