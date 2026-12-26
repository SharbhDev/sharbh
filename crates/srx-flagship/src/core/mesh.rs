//! Procedural beveled 3D meshes and 6 distinct Match-3 polyhedral silhouettes.

use crate::core::math::Vec3;
use crate::core::protocol::{CmdOp, MeshId, push_f32, push_u16, push_u32};
use std::f32::consts::TAU;

/// Interleaved vertex (`position[3]`, `normal[3]`, `uv[2]` = 32 B).
#[derive(Debug, Clone)]
pub struct MeshData {
    pub id: MeshId,
    pub verts: Vec<f32>,
    pub indices: Vec<u16>,
}

impl MeshData {
    fn new(id: MeshId) -> Self {
        Self {
            id,
            verts: Vec::new(),
            indices: Vec::new(),
        }
    }

    fn push_vert(&mut self, p: [f32; 3], n: [f32; 3], uv: [f32; 2]) -> u16 {
        let Ok(idx) = u16::try_from(self.verts.len() / 8) else {
            return u16::MAX;
        };
        self.verts.extend_from_slice(&p);
        self.verts.extend_from_slice(&n);
        self.verts.extend_from_slice(&uv);
        idx
    }

    fn push_tri(&mut self, a: [f32; 3], b: [f32; 3], c: [f32; 3]) {
        let va = Vec3::new(a[0], a[1], a[2]);
        let vb = Vec3::new(b[0], b[1], b[2]);
        let vc = Vec3::new(c[0], c[1], c[2]);
        let n = vb.sub(va).cross(vc.sub(va)).normalize().to_array();
        let i0 = self.push_vert(a, n, [a[0] * 0.5 + 0.5, a[2] * 0.5 + 0.5]);
        let i1 = self.push_vert(b, n, [b[0] * 0.5 + 0.5, b[2] * 0.5 + 0.5]);
        let i2 = self.push_vert(c, n, [c[0] * 0.5 + 0.5, c[2] * 0.5 + 0.5]);
        self.indices.extend_from_slice(&[i0, i1, i2]);
    }

    fn push_quad(&mut self, a: [f32; 3], b: [f32; 3], c: [f32; 3], d: [f32; 3]) {
        let va = Vec3::new(a[0], a[1], a[2]);
        let vb = Vec3::new(b[0], b[1], b[2]);
        let vc = Vec3::new(c[0], c[1], c[2]);
        let n = vb.sub(va).cross(vc.sub(va)).normalize().to_array();
        let i0 = self.push_vert(a, n, [0.0, 0.0]);
        let i1 = self.push_vert(b, n, [1.0, 0.0]);
        let i2 = self.push_vert(c, n, [1.0, 1.0]);
        let i3 = self.push_vert(d, n, [0.0, 1.0]);
        self.indices.extend_from_slice(&[i0, i1, i2, i0, i2, i3]);
    }

    fn push_box(&mut self, cx: f32, cy: f32, cz: f32, hx: f32, hy: f32, hz: f32) {
        let (x0, x1) = (cx - hx, cx + hx);
        let (y0, y1) = (cy - hy, cy + hy);
        let (z0, z1) = (cz - hz, cz + hz);
        // Front (+Z), Back (-Z), Right (+X), Left (-X), Top (+Y), Bottom (-Y).
        self.push_quad([x0, y0, z1], [x1, y0, z1], [x1, y1, z1], [x0, y1, z1]);
        self.push_quad([x1, y0, z0], [x0, y0, z0], [x0, y1, z0], [x1, y1, z0]);
        self.push_quad([x1, y0, z1], [x1, y0, z0], [x1, y1, z0], [x1, y1, z1]);
        self.push_quad([x0, y0, z0], [x0, y0, z1], [x0, y1, z1], [x0, y1, z0]);
        self.push_quad([x0, y1, z1], [x1, y1, z1], [x1, y1, z0], [x0, y1, z0]);
        self.push_quad([x0, y0, z0], [x1, y0, z0], [x1, y0, z1], [x0, y0, z1]);
    }

    fn push_prism(&mut self, sides: usize, radius: f32, half_h: f32, top_scale: f32, twist: f32) {
        for i in 0..sides {
            let a0 = (i as f32) * TAU / (sides as f32);
            let a1 = ((i + 1) as f32) * TAU / (sides as f32);
            let (s0, c0) = a0.sin_cos();
            let (s1, c1) = a1.sin_cos();
            let (ts0, tc0) = (a0 + twist).sin_cos();
            let (ts1, tc1) = (a1 + twist).sin_cos();
            let b0 = [c0 * radius, -half_h, s0 * radius];
            let b1 = [c1 * radius, -half_h, s1 * radius];
            let t0 = [tc0 * radius * top_scale, half_h, ts0 * radius * top_scale];
            let t1 = [tc1 * radius * top_scale, half_h, ts1 * radius * top_scale];
            self.push_quad(b0, t0, t1, b1);
            self.push_tri([0.0, half_h, 0.0], t1, t0);
            self.push_tri([0.0, -half_h, 0.0], b0, b1);
        }
    }

    fn push_bipyramid(&mut self, sides: usize, radius: f32, h_top: f32, h_bot: f32) {
        for i in 0..sides {
            let a0 = (i as f32) * TAU / (sides as f32);
            let a1 = ((i + 1) as f32) * TAU / (sides as f32);
            let p0 = [a0.cos() * radius, 0.0, a0.sin() * radius];
            let p1 = [a1.cos() * radius, 0.0, a1.sin() * radius];
            self.push_tri([0.0, h_top, 0.0], p1, p0);
            self.push_tri([0.0, -h_bot, 0.0], p0, p1);
        }
    }

    pub fn encode_upload(&self, out: &mut Vec<u8>) {
        let vc = (self.verts.len() / 8).min(usize::from(u16::MAX));
        let ic = self.indices.len().min(u32::MAX as usize);
        out.push(CmdOp::UploadMesh as u8);
        out.push(self.id as u8);
        push_u32(out, vc as u32);
        push_u32(out, ic as u32);
        for &v in &self.verts[..vc * 8] {
            push_f32(out, v);
        }
        for &i in &self.indices[..ic] {
            push_u16(out, i);
        }
    }
}

/// Build all 16 procedural meshes uploaded once at startup.
pub fn build_all_meshes() -> Vec<MeshData> {
    vec![
        build_slab(),
        build_rail(),
        build_train_car(),
        build_ramp(),
        build_low_barrier(),
        build_high_barrier(),
        build_bevel_cube(),
        build_capsule_limb(),
        build_hoverboard(),
        build_orb(),
        build_octa_gem(),
        build_hex_prism_gem(),
        build_cut_diamond(),
        build_prism_teardrop(),
        build_star_facet(),
        build_board_frame(),
    ]
}

fn build_slab() -> MeshData {
    let mut m = MeshData::new(MeshId::Slab);
    m.push_box(0.0, -0.1, 0.0, 4.8, 0.1, 4.2);
    m
}

fn build_rail() -> MeshData {
    let mut m = MeshData::new(MeshId::Rail);
    m.push_box(0.0, 0.08, 0.0, 0.09, 0.08, 4.2);
    m.push_box(0.0, 0.17, 0.0, 0.13, 0.025, 4.2);
    m
}

fn build_train_car() -> MeshData {
    let mut m = MeshData::new(MeshId::TrainCar);
    // Main armored commuter body + sloped nose + roof HVAC ribs.
    m.push_box(0.0, 1.15, 0.0, 1.02, 1.1, 4.0);
    m.push_box(0.0, 2.31, -0.2, 0.86, 0.1, 3.2);
    m.push_box(0.0, 0.14, 0.0, 0.9, 0.14, 3.6);
    m.push_box(0.0, 1.48, 4.04, 0.88, 0.42, 0.08);
    // Roof AC pods.
    m.push_box(0.0, 2.46, -1.8, 0.56, 0.09, 0.65);
    m.push_box(0.0, 2.46, 1.5, 0.56, 0.09, 0.65);
    m
}

fn build_ramp() -> MeshData {
    let mut m = MeshData::new(MeshId::Ramp);
    let (x0, x1) = (-0.98, 0.98);
    let (z0, z1) = (-3.6, 3.6);
    let y1 = 2.25;
    // Sloped deck facing +Z approaching player.
    m.push_quad([x0, 0.0, z1], [x1, 0.0, z1], [x1, y1, z0], [x0, y1, z0]);
    m.push_quad([x1, 0.0, z0], [x0, 0.0, z0], [x0, y1, z0], [x1, y1, z0]);
    m.push_tri([x0, 0.0, z1], [x0, y1, z0], [x0, 0.0, z0]);
    m.push_tri([x1, 0.0, z0], [x1, y1, z0], [x1, 0.0, z1]);
    m.push_quad([x0, 0.0, z0], [x1, 0.0, z0], [x1, 0.0, z1], [x0, 0.0, z1]);
    m
}

fn build_low_barrier() -> MeshData {
    let mut m = MeshData::new(MeshId::LowBarrier);
    m.push_box(-0.85, 0.52, 0.0, 0.1, 0.52, 0.14);
    m.push_box(0.85, 0.52, 0.0, 0.1, 0.52, 0.14);
    m.push_box(0.0, 0.78, 0.0, 1.0, 0.24, 0.16);
    m.push_box(0.0, 0.34, 0.0, 0.92, 0.09, 0.12);
    m
}

fn build_high_barrier() -> MeshData {
    let mut m = MeshData::new(MeshId::HighBarrier);
    m.push_box(-0.92, 1.35, 0.0, 0.11, 1.35, 0.16);
    m.push_box(0.92, 1.35, 0.0, 0.11, 1.35, 0.16);
    m.push_box(0.0, 1.92, 0.0, 1.06, 0.78, 0.18);
    m
}

fn build_bevel_cube() -> MeshData {
    let mut m = MeshData::new(MeshId::BevelCube);
    m.push_prism(4, 0.52, 0.26, 0.84, 0.0);
    m.push_prism(4, 0.44, 0.36, 0.74, 0.0);
    m
}

fn build_capsule_limb() -> MeshData {
    let mut m = MeshData::new(MeshId::CapsuleLimb);
    m.push_prism(8, 0.24, 0.38, 0.92, 0.0);
    m.push_bipyramid(8, 0.24, 0.54, 0.0);
    m.push_box(0.0, -0.34, 0.0, 0.18, 0.12, 0.18);
    m
}

fn build_hoverboard() -> MeshData {
    let mut m = MeshData::new(MeshId::Hoverboard);
    m.push_box(0.0, 0.06, 0.0, 0.36, 0.055, 0.92);
    m.push_box(0.0, 0.11, 0.86, 0.28, 0.05, 0.18);
    m.push_box(0.0, 0.11, -0.86, 0.28, 0.05, 0.18);
    m
}

fn build_orb() -> MeshData {
    let mut m = MeshData::new(MeshId::Orb);
    m.push_bipyramid(10, 0.38, 0.42, 0.42);
    m
}

fn build_octa_gem() -> MeshData {
    let mut m = MeshData::new(MeshId::OctaGem);
    m.push_bipyramid(4, 0.46, 0.52, 0.52);
    m
}

fn build_hex_prism_gem() -> MeshData {
    let mut m = MeshData::new(MeshId::HexPrismGem);
    m.push_prism(6, 0.42, 0.34, 0.86, 0.0);
    m
}

fn build_cut_diamond() -> MeshData {
    let mut m = MeshData::new(MeshId::CutDiamond);
    m.push_bipyramid(8, 0.44, 0.26, 0.52);
    m.push_prism(8, 0.32, 0.28, 0.65, 0.0);
    m
}

fn build_prism_teardrop() -> MeshData {
    let mut m = MeshData::new(MeshId::PrismTeardrop);
    m.push_bipyramid(6, 0.40, 0.60, 0.34);
    m
}

fn build_star_facet() -> MeshData {
    let mut m = MeshData::new(MeshId::StarFacet);
    // Five-point star crystal extruded along Z/Y for strong silhouette separation.
    let pts = 10usize;
    for i in 0..pts {
        let a0 = (i as f32) * TAU / (pts as f32);
        let a1 = ((i + 1) as f32) * TAU / (pts as f32);
        let r0 = if i % 2 == 0 { 0.48 } else { 0.24 };
        let r1 = if (i + 1) % 2 == 0 { 0.48 } else { 0.24 };
        let p0 = [a0.cos() * r0, a0.sin() * r0, 0.0];
        let p1 = [a1.cos() * r1, a1.sin() * r1, 0.0];
        m.push_tri([0.0, 0.0, 0.24], p0, p1);
        m.push_tri([0.0, 0.0, -0.24], p1, p0);
    }
    m
}

fn build_board_frame() -> MeshData {
    let mut m = MeshData::new(MeshId::BoardFrame);
    m.push_box(0.0, 0.0, -0.35, 4.9, 4.9, 0.25);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_upload_keeps_header_counts_and_emitted_payload_synchronized() {
        let mut m = MeshData::new(MeshId::Slab);
        // 1 complete vertex (8 floats) + 3 trailing unaligned floats.
        m.verts.extend_from_slice(&[1.0; 11]);
        m.indices.extend_from_slice(&[0, 0, 0]);
        let mut out = Vec::new();
        m.encode_upload(&mut out);
        // 1B op + 1B id + 4B vc + 4B ic + 1*32B verts + 3*2B indices = 48B.
        assert_eq!(out.len(), 1 + 1 + 4 + 4 + 32 + 6);
        let vc = u32::from_le_bytes([out[2], out[3], out[4], out[5]]);
        let ic = u32::from_le_bytes([out[6], out[7], out[8], out[9]]);
        assert_eq!(vc, 1);
        assert_eq!(ic, 3);
    }

    #[test]
    fn bevel_cube_top_cap_normals_face_upward() {
        let m = build_bevel_cube();
        let top_tris = m
            .indices
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|t| {
                let y0 = m.verts[usize::from(t[0]) * 8 + 1];
                let y1 = m.verts[usize::from(t[1]) * 8 + 1];
                let y2 = m.verts[usize::from(t[2]) * 8 + 1];
                y0 > 0.25
                    && y1 > 0.25
                    && y2 > 0.25
                    && (y0 - y1).abs() < 1e-4
                    && (y1 - y2).abs() < 1e-4
            })
            .collect::<Vec<_>>();
        assert!(!top_tris.is_empty());
        for t in top_tris {
            let ny = m.verts[usize::from(t[0]) * 8 + 4];
            assert!(ny > 0.9, "expected upward top-cap normal, got {ny}");
        }
    }
}
