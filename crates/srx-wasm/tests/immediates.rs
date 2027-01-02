#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Block scan tests: the interpreter must step over every WebAssembly 1.0 immediate.

use srx_wasm::{NullHostDispatcher, ParsedWasmModule, WASM_MAGIC};
use srx_wit::ExtensionLimits;

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_leb_u32(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

/// Builds a module that exports `t() -> i32` with `body` as the code of `t`.
fn module_with_body(body: &[u8]) -> Vec<u8> {
    let mut out = WASM_MAGIC.to_vec();
    // Types: 0 = () -> i32, 1 = () -> (), 2 = () -> ().
    push_section(&mut out, 1, &[3, 0x60, 0, 1, 0x7f, 0x60, 0, 0, 0x60, 0, 0]);
    push_section(&mut out, 3, &[1, 0]);
    // Table: one funcref table with min 1 so that `call_indirect` validates.
    push_section(&mut out, 4, &[1, 0x70, 0x00, 1]);
    push_section(&mut out, 5, &[1, 0x00, 1]);
    push_section(&mut out, 7, &[1, 1, b't', 0x00, 0]);
    let mut full = vec![0]; // 0 locals
    full.extend_from_slice(body);
    let mut code = vec![1];
    push_leb_u32(&mut code, full.len() as u32);
    code.extend_from_slice(&full);
    push_section(&mut out, 10, &code);
    out
}

#[test]
fn skipped_code_steps_over_every_mvp_immediate() {
    // Each instruction has immediate bytes equal to `end` (0x0b), `else` (0x05), or
    // a block opcode (0x02..=0x04). The interpreter never executes them.
    let cases: [(&str, &[u8]); 7] = [
        ("i32.load8_s offset=11", &[0x41, 0, 0x2c, 0x00, 0x0b, 0x1a]),
        ("i32.load16_u offset=11", &[0x41, 0, 0x2f, 0x01, 0x0b, 0x1a]),
        (
            "i64.store align=8 offset=11",
            &[0x41, 0, 0x42, 0, 0x37, 0x03, 0x0b],
        ),
        ("f32.const", &[0x43, 0x0b, 0, 0, 0, 0x1a]),
        ("f64.const", &[0x44, 0x05, 0, 0, 0, 0, 0, 0, 0, 0x1a]),
        ("call_indirect type 2", &[0x41, 0, 0x11, 0x02, 0x00]),
        (
            "br_table with 2 labels",
            &[0x41, 0, 0x0e, 0x02, 0x00, 0x00, 0x00],
        ),
    ];
    let limits = ExtensionLimits::default();
    let mut null = NullHostDispatcher;
    let mut failures = Vec::new();
    for (name, inner) in cases {
        // Not-taken `if` (scan by `find_if_targets`):
        // i32.const 0; if; <inner>; end; i32.const 7; end
        let mut if_body = vec![0x41, 0, 0x04, 0x40];
        if_body.extend_from_slice(inner);
        if_body.extend_from_slice(&[0x0b, 0x41, 7, 0x0b]);
        // Branch over dead code (scan by `find_matching_end`):
        // block; br 0; <inner>; end; i32.const 7; end
        let mut block_body = vec![0x02, 0x40, 0x0c, 0];
        block_body.extend_from_slice(inner);
        block_body.extend_from_slice(&[0x0b, 0x41, 7, 0x0b]);
        for (shape, body) in [("if", if_body), ("block", block_body)] {
            let wasm = module_with_body(&body);
            let parsed = ParsedWasmModule::parse(&wasm)
                .unwrap_or_else(|e| panic!("{shape} with {name} must validate: {e}"));
            match parsed.execute_export("t", &[], &limits, &mut null) {
                Ok(res) if res.values == vec![7] => {}
                Ok(res) => failures.push(format!("{shape} with {name}: got {:?}", res.values)),
                Err(e) => failures.push(format!("{shape} with {name}: {e}")),
            }
        }
    }
    assert!(failures.is_empty(), "dead code misparsed: {failures:#?}");
}
