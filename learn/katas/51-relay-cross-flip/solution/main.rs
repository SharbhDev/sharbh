/// Applies a Lights-Out cross toggle centered at `(col, row)` on a 5x5 bitmask.
/// Returns `mask` unchanged when coordinates are out of bounds.
pub fn toggle_cross(mask: u32, col: usize, row: usize) -> u32 {
    if col >= 5 || row >= 5 {
        return mask;
    }
    let mut out = mask;
    let (ic, ir) = (col as isize, row as isize);
    for (dc, dr) in [(0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)] {
        let (nc, nr) = (ic + dc, ir + dr);
        if (0..5).contains(&nc) && (0..5).contains(&nr) {
            out ^= 1u32 << ((nr as usize) * 5 + (nc as usize));
        }
    }
    out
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
