//! Bidirectional Linear GraphQL and Jira (`ADF <-> Markdown`) tracker adapters
//! plus one-way secret-scrubbed `plan/` import (`FF-087`, `FF-130`).

use crate::forges::verify_mutation_approval;
use crate::prompt::cached_secret_matcher;
use crate::types::AgentError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_policy::{ScrubStatus, SecretMatcher};
use srx_proto::ApprovalReceipt;

const MAX_ADF_DEPTH: usize = 32;
const MAX_ADF_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_TRACKER_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRACKER_ISSUES: usize = 1_000;
const MAX_ADF_MARKS_PER_NODE: usize = 8;
const MAX_ADF_BLOCKS: usize = 2_048;
const MAX_LINEAR_ID_BYTES: usize = 256;

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn strip_ansi_escapes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn strip_invisible_and_nul(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\0' && !is_bidi_or_invisible(c))
        .collect()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_safe_link_href(href: &str) -> bool {
    let trimmed = href.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2_048
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible(c)
                || matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '\\')
        })
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")
}

/// Parsed Linear issue record from GraphQL responses (`FF-087`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearIssue {
    pub id: String,
    pub identifier: String,
    pub title: String,
    pub description_md: String,
    pub state: String,
    pub url: String,
}

/// Parses Linear GraphQL `data.issues.nodes` JSON into typed [`LinearIssue`] entries.
pub fn parse_linear_issues_graphql(body: &str) -> Result<Vec<LinearIssue>, AgentError> {
    if body.len() > MAX_TRACKER_JSON_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "Linear GraphQL response exceeded maximum size".to_owned(),
        });
    }
    let val: Value = serde_json::from_str(body).map_err(|e| AgentError::TransportFailed {
        detail: format!("invalid Linear GraphQL JSON: {e}"),
    })?;
    let nodes = val
        .pointer("/data/issues/nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| AgentError::TransportFailed {
            detail: "Linear GraphQL response missing data.issues.nodes".to_owned(),
        })?;
    if nodes.len() > MAX_TRACKER_ISSUES {
        return Err(AgentError::TransportFailed {
            detail: "Linear GraphQL response exceeded maximum issue count".to_owned(),
        });
    }
    Ok(nodes
        .iter()
        .map(|n| LinearIssue {
            id: n.get("id").and_then(Value::as_str).unwrap_or("").to_owned(),
            identifier: n
                .get("identifier")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            title: n
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            description_md: n
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            state: n
                .pointer("/state/name")
                .and_then(Value::as_str)
                .unwrap_or("Todo")
                .to_owned(),
            url: n
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect())
}

/// Builds a secret-scrubbed, approval-gated Linear GraphQL `issueUpdate` mutation.
pub fn build_linear_update_mutation(
    issue_id: &str,
    title: Option<&str>,
    description_md: Option<&str>,
    approval: Option<&ApprovalReceipt>,
    now_ns: i64,
) -> Result<String, AgentError> {
    verify_mutation_approval(approval, now_ns)?;
    if issue_id.trim().is_empty()
        || issue_id.len() > MAX_LINEAR_ID_BYTES
        || issue_id
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err(AgentError::PolicyDenied {
            reason: "invalid Linear issue_id".to_owned(),
        });
    }
    let matcher = cached_secret_matcher();
    if matches!(
        matcher.scan(issue_id.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(AgentError::SecretBlocked);
    }
    let mut input = serde_json::Map::new();
    if let Some(t) = title {
        let clean = strip_invisible_and_nul(t);
        input.insert("title".to_owned(), Value::String(matcher.redact(&clean).0));
    }
    if let Some(d) = description_md {
        let clean = strip_invisible_and_nul(d);
        input.insert(
            "description".to_owned(),
            Value::String(matcher.redact(&clean).0),
        );
    }
    Ok(json!({
        "query": "mutation($id:String!,$input:IssueUpdateInput!){issueUpdate(id:$id,input:$input){success issue{id identifier}}}",
        "variables": {
            "id": issue_id,
            "input": Value::Object(input),
        }
    })
    .to_string())
}

/// Parsed Jira issue record with Markdown converted from Atlassian Document Format (`FF-087`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JiraIssue {
    pub key: String,
    pub summary: String,
    pub description_md: String,
    pub status: String,
    pub url: String,
}

/// Converts Atlassian Document Format (`ADF`) JSON into Markdown (`FF-087`).
pub fn adf_to_markdown(node: &Value) -> String {
    let mut out = String::new();
    render_adf_node(node, &mut out, 0);
    out.trim_end().to_owned()
}

fn render_adf_node(node: &Value, out: &mut String, depth: usize) {
    if depth >= MAX_ADF_DEPTH || out.len() >= MAX_ADF_OUTPUT_BYTES {
        return;
    }
    let node_type = node.get("type").and_then(Value::as_str).unwrap_or("");
    let content = node.get("content").and_then(Value::as_array);
    match node_type {
        "doc" => {
            if let Some(children) = content {
                for (i, child) in children.iter().enumerate() {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    if i > 0 && !out.ends_with("\n\n") {
                        out.push('\n');
                    }
                    render_adf_node(child, out, depth + 1);
                }
            }
        }
        "heading" => {
            let level = node
                .pointer("/attrs/level")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .clamp(1, 6) as usize;
            for _ in 0..level {
                out.push('#');
            }
            out.push(' ');
            if let Some(children) = content {
                for child in children {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    render_adf_inline(child, out);
                }
            }
            out.push('\n');
        }
        "paragraph" => {
            if let Some(children) = content {
                for child in children {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    render_adf_inline(child, out);
                }
            }
            out.push('\n');
        }
        "bulletList" => {
            if let Some(children) = content {
                for item in children {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    out.push_str("- ");
                    render_adf_list_item(item, out, depth + 1);
                }
            }
        }
        "orderedList" => {
            if let Some(children) = content {
                for (idx, item) in children.iter().enumerate() {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    out.push_str(&format!("{}. ", idx + 1));
                    render_adf_list_item(item, out, depth + 1);
                }
            }
        }
        "codeBlock" => {
            let lang: String = node
                .pointer("/attrs/language")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .filter(|c| {
                    !c.is_control()
                        && !is_bidi_or_invisible(*c)
                        && *c != '`'
                        && *c != '\n'
                        && *c != '\r'
                })
                .collect();
            let mut code_buf = String::new();
            let remaining = MAX_ADF_OUTPUT_BYTES.saturating_sub(out.len());
            if let Some(children) = content {
                for child in children {
                    if code_buf.len() >= remaining {
                        break;
                    }
                    if let Some(text) = child.get("text").and_then(Value::as_str) {
                        let avail = remaining.saturating_sub(code_buf.len());
                        code_buf.push_str(truncate_utf8(text, avail));
                    }
                }
            }
            let mut max_run = 0usize;
            let mut cur_run = 0usize;
            for b in code_buf.bytes() {
                if b == b'`' {
                    cur_run += 1;
                    if cur_run > max_run {
                        max_run = cur_run;
                    }
                } else {
                    cur_run = 0;
                }
            }
            let fence_len = max_run
                .max(2)
                .saturating_add(1)
                .min(MAX_ADF_OUTPUT_BYTES / 4);
            let fence = "`".repeat(fence_len);
            let push_capped = |dst: &mut String, s: &str| {
                let avail = MAX_ADF_OUTPUT_BYTES.saturating_sub(dst.len());
                if avail > 0 {
                    dst.push_str(truncate_utf8(s, avail));
                }
            };
            push_capped(out, &fence);
            push_capped(out, &lang);
            push_capped(out, "\n");
            push_capped(out, &code_buf);
            if !out.ends_with('\n') {
                push_capped(out, "\n");
            }
            push_capped(out, &fence);
            push_capped(out, "\n");
        }
        "hardBreak" => out.push('\n'),
        _ => {
            if let Some(children) = content {
                for child in children {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    render_adf_node(child, out, depth + 1);
                }
            }
        }
    }
}

fn render_adf_list_item(item: &Value, out: &mut String, depth: usize) {
    if depth >= MAX_ADF_DEPTH || out.len() >= MAX_ADF_OUTPUT_BYTES {
        return;
    }
    if let Some(children) = item.get("content").and_then(Value::as_array) {
        for child in children {
            if let Some(inlines) = child.get("content").and_then(Value::as_array) {
                for inline in inlines {
                    if out.len() >= MAX_ADF_OUTPUT_BYTES {
                        break;
                    }
                    render_adf_inline(inline, out);
                }
            }
        }
    }
    out.push('\n');
}

fn render_adf_inline(node: &Value, out: &mut String) {
    if out.len() >= MAX_ADF_OUTPUT_BYTES {
        return;
    }
    match node.get("type").and_then(Value::as_str).unwrap_or("") {
        "hardBreak" => out.push('\n'),
        "text" => {
            let remaining = MAX_ADF_OUTPUT_BYTES.saturating_sub(out.len());
            if remaining == 0 {
                return;
            }
            let text = node.get("text").and_then(Value::as_str).unwrap_or("");
            let mut rendered = truncate_utf8(text, remaining).to_owned();
            if let Some(marks) = node.get("marks").and_then(Value::as_array) {
                for mark in marks.iter().take(MAX_ADF_MARKS_PER_NODE) {
                    if rendered.len() >= remaining {
                        break;
                    }
                    let next = match mark.get("type").and_then(Value::as_str).unwrap_or("") {
                        "code" => Some(format!("`{rendered}`")),
                        "strong" => Some(format!("**{rendered}**")),
                        "em" => Some(format!("*{rendered}*")),
                        "link" => {
                            let href = mark
                                .pointer("/attrs/href")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if is_safe_link_href(href) {
                                Some(format!("[{rendered}]({href})"))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(wrapped) = next {
                        if wrapped.len() > remaining {
                            break;
                        }
                        rendered = wrapped;
                    }
                }
            }
            out.push_str(truncate_utf8(&rendered, remaining));
        }
        _ => {}
    }
}

/// Converts Markdown into Atlassian Document Format (`ADF`) JSON (`FF-087`).
pub fn markdown_to_adf(md: &str) -> Value {
    let bounded = truncate_utf8(md, MAX_ADF_OUTPUT_BYTES);
    let mut content: Vec<Value> = Vec::new();
    let mut lines = bounded.lines().peekable();

    while let Some(line) = lines.next() {
        if content.len() >= MAX_ADF_BLOCKS {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(lang_raw) = trimmed.strip_prefix("```") {
            let lang = lang_raw.trim();
            let mut code = String::new();
            for next in lines.by_ref() {
                if next.trim_end() == "```" {
                    break;
                }
                if !code.is_empty() {
                    code.push('\n');
                }
                code.push_str(next);
            }
            let attrs = if lang.is_empty() {
                json!({})
            } else {
                json!({ "language": lang })
            };
            content.push(json!({
                "type": "codeBlock",
                "attrs": attrs,
                "content": [{ "type": "text", "text": code }]
            }));
            continue;
        }
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            let text = trimmed[hashes + 1..].trim();
            content.push(json!({
                "type": "heading",
                "attrs": { "level": hashes },
                "content": parse_inline_adf(text)
            }));
            continue;
        }
        if let Some(first_item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            let mut items = vec![json!({
                "type": "listItem",
                "content": [{ "type": "paragraph", "content": parse_inline_adf(first_item) }]
            })];
            while let Some(peeked) = lines.peek().copied() {
                if let Some(item_text) = peeked
                    .trim_end()
                    .strip_prefix("- ")
                    .or_else(|| peeked.trim_end().strip_prefix("* "))
                {
                    let _ = lines.next();
                    items.push(json!({
                        "type": "listItem",
                        "content": [{ "type": "paragraph", "content": parse_inline_adf(item_text) }]
                    }));
                } else {
                    break;
                }
            }
            content.push(json!({ "type": "bulletList", "content": items }));
            continue;
        }
        if let Some((_num, first_item)) = split_ordered_prefix(trimmed) {
            let mut items = vec![json!({
                "type": "listItem",
                "content": [{ "type": "paragraph", "content": parse_inline_adf(first_item) }]
            })];
            while let Some(peeked) = lines.peek().copied() {
                if let Some((_n, item_text)) = split_ordered_prefix(peeked.trim_end()) {
                    let _ = lines.next();
                    items.push(json!({
                        "type": "listItem",
                        "content": [{ "type": "paragraph", "content": parse_inline_adf(item_text) }]
                    }));
                } else {
                    break;
                }
            }
            content.push(json!({ "type": "orderedList", "content": items }));
            continue;
        }
        content.push(json!({
            "type": "paragraph",
            "content": parse_inline_adf(trimmed)
        }));
    }

    json!({
        "version": 1,
        "type": "doc",
        "content": content
    })
}

fn split_ordered_prefix(line: &str) -> Option<(&str, &str)> {
    let (num, rest) = line.split_once(". ")?;
    if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
        Some((num, rest))
    } else {
        None
    }
}

fn parse_inline_adf(text: &str) -> Vec<Value> {
    let mut nodes = Vec::new();
    let mut buf = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;

    let flush_buf = |b: &mut String, out: &mut Vec<Value>| {
        if !b.is_empty() {
            out.push(json!({ "type": "text", "text": std::mem::take(b) }));
        }
    };

    while i < chars.len() {
        if chars[i] == '`'
            && let Some(end) = chars[i + 1..].iter().position(|&c| c == '`')
        {
            flush_buf(&mut buf, &mut nodes);
            let inner: String = chars[i + 1..i + 1 + end].iter().collect();
            nodes.push(json!({
                "type": "text",
                "text": inner,
                "marks": [{ "type": "code" }]
            }));
            i += end + 2;
            continue;
        }
        if i + 1 < chars.len()
            && chars[i] == '*'
            && chars[i + 1] == '*'
            && let Some(end) = chars[i + 2..].windows(2).position(|w| w == ['*', '*'])
        {
            flush_buf(&mut buf, &mut nodes);
            let inner: String = chars[i + 2..i + 2 + end].iter().collect();
            nodes.push(json!({
                "type": "text",
                "text": inner,
                "marks": [{ "type": "strong" }]
            }));
            i += end + 4;
            continue;
        }
        if chars[i] == '*'
            && let Some(end) = chars[i + 1..].iter().position(|&c| c == '*')
        {
            flush_buf(&mut buf, &mut nodes);
            let inner: String = chars[i + 1..i + 1 + end].iter().collect();
            nodes.push(json!({
                "type": "text",
                "text": inner,
                "marks": [{ "type": "em" }]
            }));
            i += end + 2;
            continue;
        }
        if chars[i] == '['
            && let Some(close_bracket) = chars[i + 1..].iter().position(|&c| c == ']')
        {
            let after_bracket = i + 1 + close_bracket + 1;
            if chars.get(after_bracket) == Some(&'(')
                && let Some(close_paren) = chars[after_bracket + 1..].iter().position(|&c| c == ')')
            {
                flush_buf(&mut buf, &mut nodes);
                let label: String = chars[i + 1..i + 1 + close_bracket].iter().collect();
                let href: String = chars[after_bracket + 1..after_bracket + 1 + close_paren]
                    .iter()
                    .collect();
                if is_safe_link_href(&href) {
                    nodes.push(json!({
                        "type": "text",
                        "text": label,
                        "marks": [{ "type": "link", "attrs": { "href": href } }]
                    }));
                } else {
                    nodes.push(json!({
                        "type": "text",
                        "text": label
                    }));
                }
                i = after_bracket + 1 + close_paren + 1;
                continue;
            }
        }
        buf.push(chars[i]);
        i += 1;
    }
    flush_buf(&mut buf, &mut nodes);
    nodes
}

/// Parses one Jira REST API v3 issue JSON response into [`JiraIssue`].
pub fn parse_jira_issue_json(body: &str) -> Result<JiraIssue, AgentError> {
    if body.len() > MAX_TRACKER_JSON_BYTES {
        return Err(AgentError::TransportFailed {
            detail: "Jira issue JSON exceeded maximum size".to_owned(),
        });
    }
    let val: Value = serde_json::from_str(body).map_err(|e| AgentError::TransportFailed {
        detail: format!("invalid Jira issue JSON: {e}"),
    })?;
    let desc_md = val
        .pointer("/fields/description")
        .map(adf_to_markdown)
        .unwrap_or_default();
    Ok(JiraIssue {
        key: val
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        summary: val
            .pointer("/fields/summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        description_md: desc_md,
        status: val
            .pointer("/fields/status/name")
            .and_then(Value::as_str)
            .unwrap_or("Open")
            .to_owned(),
        url: val
            .get("self")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

/// Builds a secret-scrubbed, approval-gated Jira REST v3 issue update JSON payload with ADF body.
pub fn build_jira_update_payload(
    summary: Option<&str>,
    description_md: Option<&str>,
    approval: Option<&ApprovalReceipt>,
    now_ns: i64,
) -> Result<String, AgentError> {
    verify_mutation_approval(approval, now_ns)?;
    let matcher = cached_secret_matcher();
    let mut fields = serde_json::Map::new();
    if let Some(s) = summary {
        let clean = strip_invisible_and_nul(s);
        fields.insert(
            "summary".to_owned(),
            Value::String(matcher.redact(&clean).0),
        );
    }
    if let Some(d) = description_md {
        let clean = strip_invisible_and_nul(d);
        let scrubbed = matcher.redact(&clean).0;
        fields.insert("description".to_owned(), markdown_to_adf(&scrubbed));
    }
    Ok(json!({ "fields": Value::Object(fields) }).to_string())
}

fn sanitize_plan_text(raw: &str) -> String {
    let matcher = cached_secret_matcher();
    let de_ansi = strip_ansi_escapes(raw);
    let stripped: String = de_ansi
        .chars()
        .filter(|&c| (c == '\n' || c == '\t' || !c.is_control()) && !is_bidi_or_invisible(c))
        .collect();
    let redacted = matcher.redact(&stripped).0;
    truncate_utf8(&redacted, MAX_ADF_OUTPUT_BYTES).to_owned()
}

fn escape_toml_single_line(raw: &str, max_bytes: usize) -> String {
    let matcher = cached_secret_matcher();
    let de_ansi = strip_ansi_escapes(raw);
    let normalized: String = de_ansi
        .chars()
        .filter(|&c| !is_bidi_or_invisible(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let scrubbed = matcher.redact(&normalized).0;
    let mut escaped = String::with_capacity(scrubbed.len().min(max_bytes));
    for c in scrubbed.chars() {
        let next = match c {
            '\\' => "\\\\",
            '"' => "\\\"",
            _ => {
                if escaped.len() + c.len_utf8() > max_bytes {
                    break;
                }
                escaped.push(c);
                continue;
            }
        };
        if escaped.len() + next.len() > max_bytes {
            break;
        }
        escaped.push_str(next);
    }
    escaped
}

/// Renders a one-way `plan/` task Markdown document tagged `trust_rank = 0` (`FF-130`).
pub fn import_tracker_issue_to_plan_markdown(
    plan_id: &str,
    plan_key: &str,
    source_system: &str,
    external_id: &str,
    title: &str,
    body_md: &str,
) -> String {
    let clean_plan_id = escape_toml_single_line(plan_id, 128);
    let clean_plan_key = escape_toml_single_line(plan_key, 128);
    let clean_title = escape_toml_single_line(title, 256);
    let clean_source = escape_toml_single_line(source_system, 64);
    let clean_ext = escape_toml_single_line(external_id, 128);
    let heading_title: String = sanitize_plan_text(title)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean_body = sanitize_plan_text(body_md);
    format!(
        "<!-- srx:plan:meta -->\n\
```toml\n\
schema_version = 1\n\
id = \"{clean_plan_id}\"\n\
key = \"{clean_plan_key}\"\n\
kind = \"task\"\n\
title = \"{clean_title}\"\n\
status = \"backlog\"\n\
priority = \"p2\"\n\
depends_on = []\n\
labels = [\"imported\", \"{clean_source}\"]\n\
\n\
[ext]\n\
source = \"{clean_source}\"\n\
external_id = \"{clean_ext}\"\n\
trust_rank = 0\n\
```\n\
\n\
# {heading_title}\n\
\n\
{clean_body}\n"
    )
}

#[cfg(test)]
mod trackers_hardening_tests {
    use super::*;

    #[test]
    fn sanitize_and_href_block_ansi_and_unicode_tags() {
        assert!(!is_safe_link_href("https://example.com/a\u{E0061}"));
        assert!(is_safe_link_href("https://example.com/issues/1"));

        let cleaned = sanitize_plan_text("\x1b[31mIssue\x1b[0m \x1b]0;evil\x07body\u{E0061}");
        assert_eq!(cleaned, "Issue body");

        let toml = escape_toml_single_line("\x1b[1mTitle\x1b[0m\u{3164}", 64);
        assert_eq!(toml, "Title");
    }
}
