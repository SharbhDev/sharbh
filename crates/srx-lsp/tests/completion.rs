//! Completion item parsing tests.

use serde_json::json;
use srx_lsp::{InMemoryLspTransport, LspClient, LspPosition};

#[test]
fn completion_prefers_text_edit_new_text_and_disables_snippets()
-> Result<(), Box<dyn std::error::Error>> {
    let mut tx = InMemoryLspTransport::new();
    tx.push_incoming(json!({ "jsonrpc": "2.0", "id": 1, "result": { "capabilities": {} } }));
    tx.push_incoming(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": { "isIncomplete": false, "items": [
            {
                "label": "push(\u{2026})",
                "insertTextFormat": 1,
                "textEdit": {
                    "range": {
                        "start": { "line": 0, "character": 2 },
                        "end": { "line": 0, "character": 4 }
                    },
                    "newText": "push"
                }
            },
            {
                "label": "len",
                "insertText": "ignored",
                "textEdit": {
                    "insert": {
                        "start": { "line": 0, "character": 2 },
                        "end": { "line": 0, "character": 4 }
                    },
                    "replace": {
                        "start": { "line": 0, "character": 2 },
                        "end": { "line": 0, "character": 5 }
                    },
                    "newText": "len"
                }
            },
            { "label": "iter", "insertText": "iter" },
            { "label": "clone" }
        ] }
    }));
    let mut client = LspClient::new(tx);
    client.initialize("file:///repo")?;

    let items = client.completion(
        "file:///repo/src/main.rs",
        LspPosition {
            line: 0,
            character: 4,
        },
    )?;
    let got: Vec<(&str, Option<&str>)> = items
        .iter()
        .map(|i| (i.label.as_str(), i.insert_text.as_deref()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("push(\u{2026})", Some("push")),
            ("len", Some("len")),
            ("iter", Some("iter")),
            ("clone", None),
        ]
    );
    // Completion results carry plain text only, so the client must not ask for snippets.
    let init_caps = &client.transport_mut().sent[0]["params"]["capabilities"];
    assert_eq!(
        init_caps["textDocument"]["completion"]["completionItem"]["snippetSupport"],
        json!(false)
    );
    Ok(())
}
