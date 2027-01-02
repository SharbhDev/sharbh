<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293f0-0002-7000-8000-000000000002"
key = "t-zed-wave1-editor-lsp"
kind = "task"
title = "Implement GPUI editor canvas, multibuffer, splits, palette, LSP, and Vim/Helix engine"
status = "blocked"
priority = "p0"
epic = "e-cp0h-zed-parity"
depends_on = ["t-crate-srx-ui", "t-crate-srx-editor", "t-crate-srx-verify-index"]
labels = ["checkpoint-0h", "zed-parity", "wave-1"]

[ext]
checkpoint = "0H"
crates = ["srx-editor", "srx-index", "srx-kit", "srx-ui"]
freeze = ["FF-155", "FF-156", "FF-157", "FF-158", "FF-159"]
milestone = "v0.2.0"
spec = "features/editor.md"
```

# Implement GPUI editor canvas, multibuffer, splits, palette, LSP, and Vim/Helix engine

## Status Evidence

The [multibuffer code](../../crates/srx-editor/src/multibuffer.rs) and [LSP client](../../crates/srx-index/src/lsp_client.rs) pair with `UndoTree::restore_node` and editable search/diagnostics multibuffer actions in [workspace.rs](../../crates/srx-ui/src/workspace.rs). `TuiEditorState` routes Vim and Helix keys through `DefaultModalEngine` (`/keymap vim|helix`), and cross-surface suites in [srx-tui](../../crates/srx-tui/tests/modal_conformance.rs) and [srx-ui](../../crates/srx-ui/tests/modal_conformance.rs) verify motions, operators, text objects, registers, marks, macros, and Ex commands. Closed gaps: [#1542](https://github.com/Tantrh/sharbh/issues/1542), [#1543](https://github.com/Tantrh/sharbh/issues/1543).

Open gaps: [#1532](https://github.com/Tantrh/sharbh/issues/1532), [#1533](https://github.com/Tantrh/sharbh/issues/1533), [#1535](https://github.com/Tantrh/sharbh/issues/1535).

## Scope

Implement clean-room `MIT` Wave 1 Zed Editor parity in `srx-editor`, `srx-index`, `srx-kit`, and `srx-ui`.
Keep RSCode Checkpoint `0G` (`srx-editor::{editing,history}`, 3-way merge) and Antigravity UI controls intact.

## Acceptance Criteria

* Add `UndoTree`, `FoldIndex`, passive modelines, `MultiBuffer`, and full Vim/Helix modal execution in `srx-editor`.
* Add `16`-language registry, passive toolchain detection, and bounded JSON-RPC `2.0` LSP client in `srx-index`.
* Add `SplitNode` pane tree, tab bar, MRU switcher, docks, and fuzzy `CommandPalette` in `srx-kit`.
* Upgrade `srx-ui` to render interactive split-pane editor tabs, syntax spans, gutter markers, breadcrumbs, and Command Palette overlay.

## Summary of Changes

* Added `UndoTree`, `FoldIndex`, passive modelines, `MultiBuffer`, and Vim/Helix modal execution in `srx-editor` alongside RSCode Checkpoint `0G` (`editing`, `history`, 3-way merge).
* Added the `16`-language registry and passive toolchain detection (`srx-index::language`) alongside the bounded JSON-RPC `2.0` LSP client (`srx-index::lsp_client`).
* Added `SplitNode` pane tree, tab bar, MRU switcher, docks, and fuzzy `CommandPalette` in `srx-kit`.
* Wired Zed editor controls (`EditorCanvas`, keymap mode cycling, undo/redo, code folding chevrons, breadcrumbs, split panes, and palette actions) into `srx-ui` and the modular `gpui` desktop workbench.
