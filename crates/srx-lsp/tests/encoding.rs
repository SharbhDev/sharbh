//! Position encoding negotiation tests.

use serde_json::json;
use srx_lsp::{InMemoryLspTransport, LspClient};

#[test]
fn initialize_offers_only_utf16_positions() -> Result<(), Box<dyn std::error::Error>> {
    let mut tx = InMemoryLspTransport::new();
    tx.push_incoming(json!({ "jsonrpc": "2.0", "id": 1, "result": { "capabilities": {} } }));
    let mut client = LspClient::new(tx);
    let caps = client.initialize("file:///repo")?;
    // `CMD_LSP_*` DTOs carry UTF-16 columns. A server that may pick UTF-8 would shift every
    // column after a non-ASCII character.
    assert_eq!(
        client.transport_mut().sent[0]["params"]["capabilities"]["general"]["positionEncodings"],
        json!(["utf-16"])
    );
    assert_eq!(caps.position_encoding, srx_proto::PositionEncoding::Utf16);
    Ok(())
}
