section: Fixed

* Step over the immediates of all WebAssembly 1.0 loads, stores, `f32.const`, `f64.const`, `call_indirect`, and `br_table` in the `srx-wasm` block scan.
* Stop a not-taken `if` or a `br` over dead code from a jump to the wrong instruction.
