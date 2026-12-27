section: Fixed
* Reject changelog fragments that hold doc-header bullets (`**Author:**`, `**Date:**`, `**Version:**`, `**Status:**`, `**Standard:**`) or prose lines in `srx-flow fold-changelog`. The fold now fails closed and names the fragment path and line. Header metadata no longer reaches `CHANGELOG.md`, and prose no longer vanishes in silence.
