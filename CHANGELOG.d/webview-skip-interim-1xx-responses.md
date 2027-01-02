section: Fixed

* The Html fetch path in `srx-webview` now skips `1xx` interim responses, such as `103 Early Hints`, and reads the final response.
