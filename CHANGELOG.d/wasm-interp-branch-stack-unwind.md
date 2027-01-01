section: Fixed

* Drop extra operands on `br`, `br_if`, and `return` in the `srx-wasm` interpreter, so a branch keeps only the label or function results.
* Stop a false `operand stack overflow` trap in loops that leave an extra operand before a taken `br_if`.
