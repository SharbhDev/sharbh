section: Fixed

* The Html fetch path in `srx-webview` now follows a relative redirect such as `/login?next=https://host/`. The path no longer rejects it as a bad scheme.
* A redirect counts as absolute only when it starts with an RFC 3986 scheme and a colon.
