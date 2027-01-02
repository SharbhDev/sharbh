section: Fixed

* The mobile editor `GotoQuery` with a `path:line` target now picks the document with that exact path first. A shorter name matches only at a `/` boundary, so `a.rs:5` no longer jumps into `data.rs`.
