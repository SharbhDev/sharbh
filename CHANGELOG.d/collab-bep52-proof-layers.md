section: Fixed
* Count the omitted layers in the `BEP 52` `HashRequest` `proof_layers` field in `srx-collab`. The client now requests `log2(tree_leaves) - 1` layers and the seeder returns `proof_layers - (log2(length) - 1)` uncle hashes, so chunks longer than two hashes interoperate with spec-correct peers.
