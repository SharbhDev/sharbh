section: Fixed
* Compute the `srx-flow promote` manifest digest with the pure-Rust SHA-256 in `report::sha256_hex`. `promote` no longer needs `shasum` or `sha256sum` on the host, so it now works on a stock Windows host.
