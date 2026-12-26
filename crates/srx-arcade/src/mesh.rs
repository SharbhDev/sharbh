//! Procedural indexed 3D meshes and paired `gl.LINES` wireframe indices.

use crate::math::Vec3;
use crate::protocol::{CmdOp, MeshId, push_f32};
use core::f32::consts::TAU;

/// Interleaved vertex `(px, py, pz, nx, ny, nz)` (24 bytes stride).
pub struct MeshData {
    pub id: MeshId,
    pub verts: Vec<f32>,
    pub tris: Vec<u16>,
    pub lines: Vec<u16>,
}

impl MeshData {
    fn empty(id: MeshId) -> Self {
        Self {
            id,
            verts: Vec::new(),
            tris: Vec::new(),
            lines: Vec::new(),
        }
    }

    pub fn vertex_count(&self) -> usize {
        self.verts.len() / 6
    }

    fn add_box(&mut self, c: [f32; 3], h: [f32; 3]) {
        const F: [([f32; 3], [f32; 3], [f32; 3]); 6] = [
            ([0.0, 0.0, 1.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
            ([0.0, 0.0, -1.0], [-1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
            ([0.0, 1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, -1.0]),
            ([0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]),
            ([1.0, 0.0, 0.0], [0.0, 0.0, -1.0], [0.0, 1.0, 0.0]),
            ([-1.0, 0.0, 0.0], [0.0, 0.0, 1.0], [0.0, 1.0, 0.0]),
        ];
        for (n, u, v) in F {
            let b = self.vertex_count() as u16;
            let nv = Vec3::new(n[0], n[1], n[2]);
            for (su, sv) in [(-1.0, -1.0), (1.0, -1.0), (1.0, 1.0), (-1.0, 1.0)] {
                let p = Vec3::new(
                    c[0] + (n[0] + su * u[0] + sv * v[0]) * h[0],
                    c[1] + (n[1] + su * u[1] + sv * v[1]) * h[1],
                    c[2] + (n[2] + su * u[2] + sv * v[2]) * h[2],
                );
                push_v(&mut self.verts, p, nv);
            }
            self.tris
                .extend_from_slice(&[b, b + 1, b + 2, b, b + 2, b + 3]);
            self.lines
                .extend_from_slice(&[b, b + 1, b + 1, b + 2, b + 2, b + 3, b + 3, b]);
        }
    }

    /// Encode this mesh as a `CmdOp::UploadMesh` record.
    pub fn encode_upload(&self, out: &mut Vec<u8>) {
        let v_count = self.vertex_count().min(usize::from(u16::MAX));
        let tri_count = self.tris.len().min(usize::from(u16::MAX));
        let line_count = self.lines.len().min(usize::from(u16::MAX));
        out.push(CmdOp::UploadMesh as u8);
        out.push(self.id as u8);
        for v in [v_count as u16, tri_count as u16, line_count as u16] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.verts[..v_count * 6] {
            push_f32(out, v);
        }
        for &i in self.tris[..tri_count]
            .iter()
            .chain(self.lines[..line_count].iter())
        {
            out.extend_from_slice(&i.to_le_bytes());
        }
    }
}

fn push_v(verts: &mut Vec<f32>, p: Vec3, n: Vec3) {
    let nn = n.normalize();
    verts.extend_from_slice(&[p.x, p.y, p.z, nn.x, nn.y, nn.z]);
}

fn add_prism(id: MeshId, sides: usize, radius: f32, half_h: f32, spike_scale: f32) -> MeshData {
    let mut m = MeshData::empty(id);
    for i in 0..sides {
        let a0 = TAU * (i as f32) / (sides as f32);
        let a1 = TAU * ((i + 1) as f32) / (sides as f32);
        let am = 0.5 * (a0 + a1);
        let p0 = Vec3::new(a0.cos() * radius, -half_h, a0.sin() * radius);
        let p1 = Vec3::new(a1.cos() * radius, -half_h, a1.sin() * radius);
        let p2 = Vec3::new(a1.cos() * radius, half_h, a1.sin() * radius);
        let p3 = Vec3::new(a0.cos() * radius, half_h, a0.sin() * radius);
        let n = Vec3::new(am.cos(), 0.0, am.sin());
        let b = m.vertex_count() as u16;
        for p in [p0, p1, p2, p3] {
            push_v(&mut m.verts, p, n);
        }
        m.tris
            .extend_from_slice(&[b, b + 1, b + 2, b, b + 2, b + 3]);
        m.lines
            .extend_from_slice(&[b, b + 1, b + 1, b + 2, b + 2, b + 3]);
        for (pa, pb, apex_y) in [
            (p3, p2, half_h * spike_scale),
            (p1, p0, -half_h * spike_scale),
        ] {
            let apex = Vec3::new(0.0, apex_y, 0.0);
            let cb = m.vertex_count() as u16;
            let nc = pb.delta(pa).cross(apex.delta(pa)).normalize();
            for p in [pa, pb, apex] {
                push_v(&mut m.verts, p, nc);
            }
            m.tris.extend_from_slice(&[cb, cb + 1, cb + 2]);
            m.lines.extend_from_slice(&[cb, cb + 2, cb + 1, cb + 2]);
        }
    }
    m
}

fn add_torus(m: &mut MeshData, radii: (f32, f32), steps: (usize, usize), tilt_x: f32) {
    let (major, minor) = radii;
    let (segs, sides) = steps;
    let base = m.vertex_count() as u16;
    let (sx, cx) = tilt_x.sin_cos();
    for i in 0..segs {
        let (su, cu) = (TAU * (i as f32) / (segs as f32)).sin_cos();
        for j in 0..sides {
            let (sv, cv) = (TAU * (j as f32) / (sides as f32)).sin_cos();
            let (px, py, pz) = (
                (major + minor * cv) * cu,
                minor * sv,
                (major + minor * cv) * su,
            );
            let (nx, ny, nz) = (cv * cu, sv, cv * su);
            push_v(
                &mut m.verts,
                Vec3::new(px, py * cx - pz * sx, py * sx + pz * cx),
                Vec3::new(nx, ny * cx - nz * sx, ny * sx + nz * cx),
            );
        }
    }
    for i in 0..segs {
        let ni = (i + 1) % segs;
        for j in 0..sides {
            let nj = (j + 1) % sides;
            let a = base + (i * sides + j) as u16;
            let b = base + (ni * sides + j) as u16;
            let c = base + (ni * sides + nj) as u16;
            let d = base + (i * sides + nj) as u16;
            m.tris.extend_from_slice(&[a, b, c, a, c, d]);
            if j % 2 == 0 {
                m.lines.extend_from_slice(&[a, b]);
            }
        }
    }
}

/// Generate all 8 static procedural meshes at startup (`< 5 ms`).
pub fn build_all_meshes() -> Vec<MeshData> {
    let mut arch = MeshData::empty(MeshId::CorridorArch);
    arch.add_box([-4.4, 2.2, 0.0], [0.45, 2.6, 0.45]);
    arch.add_box([4.4, 2.2, 0.0], [0.45, 2.6, 0.45]);
    arch.add_box([0.0, 4.6, 0.0], [4.85, 0.4, 0.5]);
    arch.add_box([0.0, 4.95, 0.0], [1.1, 0.22, 0.62]);
    for sx in [-1.0f32, 1.0] {
        arch.add_box([sx * 3.75, 4.05, 0.0], [0.35, 0.35, 0.52]);
        arch.add_box([sx * 4.4, 0.25, 0.0], [0.62, 0.25, 0.62]);
        arch.add_box([sx * 4.25, 2.2, 0.0], [0.18, 0.55, 0.68]);
    }
    let mut rail = MeshData::empty(MeshId::GuideRail);
    rail.add_box([0.0, 0.0, 0.0], [0.06, 0.08, 22.0]);
    let mut torus = MeshData::empty(MeshId::DoubleTorus);
    add_torus(&mut torus, (0.58, 0.14), (20, 8), 0.0);
    add_torus(&mut torus, (0.44, 0.09), (16, 6), 1.57);
    let mut spike = add_prism(MeshId::SpikedOctahedron, 4, 0.62, 0.2, 3.6);
    spike.add_box([0.0, 0.0, 0.0], [0.78, 0.08, 0.14]);
    spike.add_box([0.0, 0.0, 0.0], [0.14, 0.08, 0.78]);
    let mut shield = MeshData::empty(MeshId::ShieldWall);
    shield.add_box([0.0, 0.7, 0.0], [1.05, 0.9, 0.08]);
    shield.add_box([0.0, 1.62, 0.0], [1.12, 0.09, 0.14]);
    shield.add_box([0.0, 0.08, 0.0], [1.12, 0.09, 0.14]);
    for sx in [-1.06f32, 1.06] {
        shield.add_box([sx, 0.85, 0.0], [0.09, 0.82, 0.14]);
    }
    let mut floor = MeshData::empty(MeshId::FloorGrid);
    floor.add_box([0.0, -0.1, 0.0], [4.4, 0.1, 24.0]);
    vec![
        arch,
        rail,
        add_prism(MeshId::HexPrism, 6, 0.58, 0.36, 1.15),
        spike,
        torus,
        shield,
        add_prism(MeshId::Shard, 3, 0.16, 0.14, 2.2),
        floor,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_upload_matches_header_counts_even_with_trailing_partial_vertex() {
        let mesh = MeshData {
            id: MeshId::Shard,
            verts: vec![1.0, 2.0, 3.0, 0.0, 1.0, 0.0, 99.0, 100.0],
            tris: vec![0, 0, 0],
            lines: vec![0, 0],
        };
        let mut out = Vec::new();
        mesh.encode_upload(&mut out);
        assert_eq!(out[0], CmdOp::UploadMesh as u8);
        assert_eq!(out[1], MeshId::Shard as u8);
        let vc = u16::from_le_bytes([out[2], out[3]]) as usize;
        let tc = u16::from_le_bytes([out[4], out[5]]) as usize;
        let lc = u16::from_le_bytes([out[6], out[7]]) as usize;
        assert_eq!((vc, tc, lc), (1, 3, 2));
        assert_eq!(out.len(), 8 + vc * 24 + (tc + lc) * 2);
    }

    #[test]
    fn all_procedural_meshes_encode_with_consistent_framing() {
        for mesh in build_all_meshes() {
            let mut out = Vec::new();
            mesh.encode_upload(&mut out);
            let vc = u16::from_le_bytes([out[2], out[3]]) as usize;
            let tc = u16::from_le_bytes([out[4], out[5]]) as usize;
            let lc = u16::from_le_bytes([out[6], out[7]]) as usize;
            assert_eq!(vc, mesh.vertex_count());
            assert_eq!(out.len(), 8 + vc * 24 + (tc + lc) * 2);
        }
    }
}
