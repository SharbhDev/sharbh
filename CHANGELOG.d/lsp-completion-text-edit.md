section: Fixed

* `srx-lsp` completion now takes the insert text from `textEdit.newText` when a server sends it, as LSP 3.17 requires, instead of the label.
* The client no longer advertises snippet support, because completion results carry plain text only.
