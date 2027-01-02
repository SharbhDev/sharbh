section: Fixed

* `srx-lsp` now offers only UTF-16 position encoding in `initialize`, so servers such as rust-analyzer no longer pick UTF-8 and shift columns after non-ASCII text.
