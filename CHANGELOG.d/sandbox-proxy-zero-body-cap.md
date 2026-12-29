section: Fixed

* Apply `DEFAULT_MAX_BODY_BYTES` to `srx-proxy` upstream responses when `max_body_bytes` is `0`, so request and response caps agree.
* Before this fix, a `0` cap collapsed to `1` byte and every longer upstream response returned `502`.
