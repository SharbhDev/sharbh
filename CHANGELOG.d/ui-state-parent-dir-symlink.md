section: Fixed
* Refuse a symlinked or non-directory parent in `save_quota_panel_file` and `save_session_headers_file` in `srx-ui`. Both savers now call the same `ensure_regular_parent_dir` guard as `save_ui_state_file`. A `link_dir -> dir` parent now fails closed.
