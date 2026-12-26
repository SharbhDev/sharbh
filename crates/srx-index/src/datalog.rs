//! Stratified `#+BEGIN_QUERY` Datalog compiler and bounded read-only SQLite executor (`FF-233`).
//!
//! Enforces `<= 4 KiB` input, `<= 6` joins, `<= 3` strata, recursive CTE depth `<= 8`,
//! `<= 1,000` rows, parameterized SQL, read-only SQLite authorizer + progress handler,
//! and permanent rejection of executable Clojure `:view` lambdas (`VIEW_LAMBDA_FORBIDDEN`).

use crate::graph::{next_graph_rev, trust_rank_val};
use crate::query::{attach_readonly_guards_recursive, clear_readonly_guards};
use crate::store::SqliteSearchIndex;
use crate::types::IndexError;
use rusqlite::params_from_iter;
use rusqlite::types::Value;
use srx_proto::{
    DatalogResultPreset, GraphDatalogQueryReq, GraphDatalogQueryResp, GraphQueryDiagnostic,
    GraphQueryRow,
};

/// Maximum accepted raw Datalog query expression length (`4 KiB`).
pub const MAX_DATALOG_BYTES: usize = 4 * 1024;
/// Maximum SQL joins permitted in a stratified Datalog query.
pub const MAX_DATALOG_JOINS: usize = 6;
/// Maximum negation stratification depth permitted in a Datalog query.
pub const MAX_DATALOG_STRATA: usize = 3;
/// Maximum recursive CTE depth permitted for `(ancestor ...)` traversal.
pub const MAX_DATALOG_RECURSIVE_DEPTH: usize = 8;
/// Maximum total Datalog clauses (including nested `not` clauses) permitted per query.
pub const MAX_DATALOG_CLAUSES: usize = 32;
/// Maximum rows returned by one Datalog query execution.
pub const MAX_DATALOG_ROWS: usize = 1_000;

/// Single allowlisted Datalog clause compiled to parameterized SQLite SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatalogClause {
    Marker(String),
    Priority(u8),
    Page(String),
    Ref(String),
    PropertyEq {
        key: String,
        value: String,
    },
    HasProperty(String),
    Ancestor {
        max_depth: u8,
        target_slug: Option<String>,
        target_uuid: Option<String>,
    },
    Not(Vec<DatalogClause>),
}

/// Validated, bounded stratified Datalog execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatalogPlan {
    pub preset: DatalogResultPreset,
    pub clauses: Vec<DatalogClause>,
    pub joins_used: u8,
    pub strata_used: u8,
    pub recursive_depth: u8,
}

fn diag(code: &str, message: impl Into<String>) -> GraphQueryDiagnostic {
    GraphQueryDiagnostic {
        code: code.to_owned(),
        message: message.into(),
    }
}

fn storage_err(err: rusqlite::Error) -> IndexError {
    IndexError::Storage {
        detail: err.to_string(),
    }
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                match ch {
                    '\\' | '"' => out.push(ch),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    } else {
        trimmed.to_owned()
    }
}

fn parse_priority_val(raw: &str) -> Option<u8> {
    let s = unquote(raw).to_ascii_uppercase();
    match s.as_str() {
        "A" | "1" | "#A" | "[#A]" => Some(1),
        "B" | "2" | "#B" | "[#B]" => Some(2),
        "C" | "3" | "#C" | "[#C]" => Some(3),
        _ => None,
    }
}

fn parse_preset(src: &str) -> DatalogResultPreset {
    let lower = src.to_ascii_lowercase();
    if let Some(idx) = lower.find(":result-preset") {
        let after = lower[idx + ":result-preset".len()..].trim_start();
        let tok = after
            .split(|c: char| c.is_whitespace() || c == '}' || c == ',' || c == ']')
            .next()
            .unwrap_or("");
        match tok.trim_start_matches(':') {
            "list" => return DatalogResultPreset::List,
            "compact" => return DatalogResultPreset::Compact,
            "count" => return DatalogResultPreset::Count,
            _ => return DatalogResultPreset::Table,
        }
    }
    DatalogResultPreset::Table
}

/// Extracts top-level `[...]` or `(...)` groups while respecting quoted strings.
fn extract_groups(src: &str) -> Result<Vec<String>, GraphQueryDiagnostic> {
    let mut out = Vec::new();
    let mut chars = src.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch.is_whitespace() || ch == ',' {
            continue;
        }
        if ch == ']' || ch == ')' {
            return Err(diag(
                "DATALOG_SYNTAX",
                format!("unmatched '{ch}' in Datalog query"),
            ));
        }
        if ch != '[' && ch != '(' {
            return Err(diag(
                "DATALOG_SYNTAX",
                format!("unexpected token starting with '{ch}' in Datalog :where section"),
            ));
        }
        let mut stack = vec![ch];
        let mut in_str = false;
        let mut escaped = false;
        let mut end = None;
        for (idx, c) in chars.by_ref() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                '"' => in_str = true,
                '[' | '(' => stack.push(c),
                ']' => {
                    if stack.pop() != Some('[') {
                        return Err(diag("DATALOG_SYNTAX", "mismatched ']' in Datalog query"));
                    }
                    if stack.is_empty() {
                        end = Some(idx);
                        break;
                    }
                }
                ')' => {
                    if stack.pop() != Some('(') {
                        return Err(diag("DATALOG_SYNTAX", "mismatched ')' in Datalog query"));
                    }
                    if stack.is_empty() {
                        end = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        if in_str {
            return Err(diag(
                "DATALOG_SYNTAX",
                "unterminated string literal in Datalog query",
            ));
        }
        let Some(close_idx) = end else {
            return Err(diag("DATALOG_SYNTAX", "unclosed bracket in Datalog query"));
        };
        out.push(src[start..=close_idx].to_owned());
    }
    Ok(out)
}

fn tokenize_flat(inner: &str) -> Result<Vec<String>, GraphQueryDiagnostic> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            c if c.is_whitespace() || c == ',' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_str {
        return Err(diag(
            "DATALOG_SYNTAX",
            "unterminated string literal in Datalog clause",
        ));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn contains_forbidden_clojure_form(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'#' && bytes.get(i + 1) == Some(&b'(') {
            return true;
        }
        if b == b':' && bytes[i..].len() >= 5 && bytes[i..i + 5].eq_ignore_ascii_case(b":view") {
            let next = bytes.get(i + 5).copied();
            if next
                .is_none_or(|n| n.is_ascii_whitespace() || matches!(n, b'}' | b']' | b')' | b','))
            {
                return true;
            }
        }
        if b == b'(' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            for kw in [
                b"fn".as_slice(),
                b"defn".as_slice(),
                b"eval".as_slice(),
                b"load-string".as_slice(),
            ] {
                if bytes[j..].len() >= kw.len() && bytes[j..j + kw.len()].eq_ignore_ascii_case(kw) {
                    let after = bytes.get(j + kw.len()).copied();
                    if after
                        .is_none_or(|n| n.is_ascii_whitespace() || matches!(n, b'[' | b'(' | b')'))
                    {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn check_clause_budget(clause_count: &mut usize) -> Result<(), GraphQueryDiagnostic> {
    *clause_count += 1;
    if *clause_count > MAX_DATALOG_CLAUSES {
        return Err(diag(
            "DATALOG_TOO_MANY_CLAUSES",
            format!("query exceeds maximum {MAX_DATALOG_CLAUSES} clauses"),
        ));
    }
    Ok(())
}

fn split_leading_paren_group(s: &str) -> Result<(&str, &str), GraphQueryDiagnostic> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = idx + 1;
                    return Ok((&s[..end], s[end..].trim()));
                }
            }
            _ => {}
        }
    }
    Err(diag("DATALOG_SYNTAX", "unclosed '(' in Datalog clause"))
}

fn count_unclosed_brackets(prefix: &str) -> usize {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for ch in prefix.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

fn parse_where_groups(
    groups: &[String],
    depth_negation: usize,
    max_strata: &mut usize,
    joins: &mut usize,
    clause_count: &mut usize,
    rec_depth: &mut u8,
) -> Result<Vec<DatalogClause>, GraphQueryDiagnostic> {
    let mut clauses = Vec::new();
    let mut idx = 0usize;
    while idx < groups.len() {
        let g = groups[idx].trim();
        if let Some(inner) = g.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let trimmed = inner.trim();
            if let Some(rest) = trimmed.strip_prefix("not")
                && rest.starts_with(|c: char| c.is_whitespace() || c == '[' || c == '(')
            {
                let next_neg = depth_negation + 1;
                if next_neg + 1 > MAX_DATALOG_STRATA {
                    return Err(diag(
                        "DATALOG_STRATA_EXCEEDED",
                        format!("query exceeds maximum {MAX_DATALOG_STRATA} negation strata"),
                    ));
                }
                if next_neg + 1 > *max_strata {
                    *max_strata = next_neg + 1;
                }
                let nested = extract_groups(rest)?;
                if nested.is_empty() {
                    return Err(diag("DATALOG_SYNTAX", "empty (not ...) clause"));
                }
                check_clause_budget(clause_count)?;
                let inner_clauses = parse_where_groups(
                    &nested,
                    next_neg,
                    max_strata,
                    joins,
                    clause_count,
                    rec_depth,
                )?;
                if inner_clauses.is_empty() {
                    return Err(diag(
                        "DATALOG_SYNTAX",
                        "negated clause produced no filterable predicates",
                    ));
                }
                if inner_clauses
                    .iter()
                    .any(|c| matches!(c, DatalogClause::Ancestor { .. }))
                    && depth_negation >= 1
                {
                    return Err(diag(
                        "DATALOG_UNSTRATIFIED_NEGATION",
                        "cyclic negation around recursive ancestor clause is rejected",
                    ));
                }
                clauses.push(DatalogClause::Not(inner_clauses));
            } else if let Some(rest) = trimmed.strip_prefix("ancestor")
                && rest.starts_with(char::is_whitespace)
            {
                if depth_negation >= 2 {
                    return Err(diag(
                        "DATALOG_UNSTRATIFIED_NEGATION",
                        "recursive ancestor clause inside nested negation is rejected",
                    ));
                }
                let toks = tokenize_flat(rest)?;
                if toks.len() < 2 || toks.len() > 3 {
                    return Err(diag(
                        "DATALOG_SYNTAX",
                        "(ancestor ?b <target> [1..=8]) requires two or three arguments",
                    ));
                }
                let second = unquote(&toks[1]);
                let depth = match toks.get(2) {
                    Some(raw_d) => {
                        let d = raw_d.parse::<u8>().map_err(|_| {
                            diag(
                                "DATALOG_INVALID_DEPTH",
                                format!("invalid ancestor depth '{raw_d}'"),
                            )
                        })?;
                        if d == 0 || usize::from(d) > MAX_DATALOG_RECURSIVE_DEPTH {
                            return Err(diag(
                                "DATALOG_INVALID_DEPTH",
                                format!(
                                    "ancestor depth must be between 1 and {MAX_DATALOG_RECURSIVE_DEPTH}"
                                ),
                            ));
                        }
                        d
                    }
                    None => MAX_DATALOG_RECURSIVE_DEPTH as u8,
                };
                *rec_depth = (*rec_depth).max(depth);
                *joins += 1;
                check_clause_budget(clause_count)?;
                let (target_slug, target_uuid) = if second.starts_with('?') {
                    (None, None)
                } else if second.contains('-') && second.len() >= 8 {
                    (None, Some(second))
                } else {
                    (Some(second.to_ascii_lowercase()), None)
                };
                clauses.push(DatalogClause::Ancestor {
                    max_depth: depth,
                    target_slug,
                    target_uuid,
                });
            } else if let Some(rest) = trimmed.strip_prefix("get")
                && rest.starts_with(char::is_whitespace)
            {
                let toks = tokenize_flat(rest)?;
                if toks.len() >= 2 {
                    let key = toks[1].trim_start_matches(':').to_ascii_lowercase();
                    *joins += 1;
                    check_clause_budget(clause_count)?;
                    clauses.push(DatalogClause::HasProperty(key));
                } else {
                    return Err(diag(
                        "DATALOG_SYNTAX",
                        "(get ?props :key) requires property key",
                    ));
                }
            } else {
                return Err(diag(
                    "DATALOG_UNSUPPORTED_CLAUSE",
                    format!("unsupported Datalog form '({trimmed})'"),
                ));
            }
        } else if let Some(inner) = g.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let trimmed = inner.trim();
            if trimmed.starts_with('(') {
                let (first, after_paren) = split_leading_paren_group(trimmed)?;
                if let Some(get_inner) =
                    first.strip_prefix("(get").and_then(|s| s.strip_suffix(')'))
                {
                    let gtoks = tokenize_flat(get_inner)?;
                    if gtoks.len() < 2 {
                        return Err(diag("DATALOG_SYNTAX", "invalid (get ...) property filter"));
                    }
                    let key = gtoks[1].trim_start_matches(':').to_ascii_lowercase();
                    *joins += 1;
                    check_clause_budget(clause_count)?;
                    if after_paren.is_empty() {
                        clauses.push(DatalogClause::HasProperty(key));
                    } else {
                        clauses.push(DatalogClause::PropertyEq {
                            key,
                            value: unquote(after_paren),
                        });
                    }
                } else {
                    return Err(diag(
                        "DATALOG_UNSUPPORTED_CLAUSE",
                        format!("unsupported bracket expression '[{trimmed}]'"),
                    ));
                }
            } else {
                let toks = tokenize_flat(trimmed)?;
                if toks.len() < 3 {
                    return Err(diag(
                        "DATALOG_SYNTAX",
                        format!("expected 3-tuple clause, got '[{trimmed}]'"),
                    ));
                }
                let attr = toks[1].as_str();
                let val = unquote(&toks[2]);
                match attr {
                    ":block/marker" => {
                        check_clause_budget(clause_count)?;
                        clauses.push(DatalogClause::Marker(val.to_ascii_uppercase()));
                    }
                    ":block/priority" => {
                        let p = parse_priority_val(&val).ok_or_else(|| {
                            diag("DATALOG_INVALID_PRIORITY", format!("bad priority '{val}'"))
                        })?;
                        check_clause_budget(clause_count)?;
                        clauses.push(DatalogClause::Priority(p));
                    }
                    ":block/page" | ":block/refs" => {
                        let is_ref = attr == ":block/refs";
                        if let Some(next_g) = groups.get(idx + 1)
                            && let Some(ni) =
                                next_g.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                        {
                            let ntoks = tokenize_flat(ni)?;
                            if ntoks.len() >= 3 && ntoks[0] == toks[2] && ntoks[1] == ":block/name"
                            {
                                let name = unquote(&ntoks[2]).to_ascii_lowercase();
                                *joins += 1;
                                check_clause_budget(clause_count)?;
                                if is_ref {
                                    clauses.push(DatalogClause::Ref(name));
                                } else {
                                    clauses.push(DatalogClause::Page(name));
                                }
                                idx += 2;
                                continue;
                            }
                        }
                        if !val.starts_with('?') {
                            *joins += 1;
                            check_clause_budget(clause_count)?;
                            if is_ref {
                                clauses.push(DatalogClause::Ref(val.to_ascii_lowercase()));
                            } else {
                                clauses.push(DatalogClause::Page(val.to_ascii_lowercase()));
                            }
                        }
                    }
                    ":block/properties" => {
                        // Paired with subsequent [(get ?props :key) "val"] clause.
                    }
                    ":block/name" => {
                        *joins += 1;
                        check_clause_budget(clause_count)?;
                        clauses.push(DatalogClause::Page(val.to_ascii_lowercase()));
                    }
                    _ => {
                        return Err(diag(
                            "DATALOG_UNSUPPORTED_ATTR",
                            format!("unsupported Datalog attribute '{attr}'"),
                        ));
                    }
                }
            }
        }
        if *joins > MAX_DATALOG_JOINS {
            return Err(diag(
                "DATALOG_TOO_MANY_JOINS",
                format!("query exceeds maximum {MAX_DATALOG_JOINS} joins"),
            ));
        }
        idx += 1;
    }
    Ok(clauses)
}

/// Parses and validates a stratified `#+BEGIN_QUERY` Datalog query without executing any code.
pub fn parse_datalog_query(raw: &str) -> Result<DatalogPlan, GraphQueryDiagnostic> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(diag("DATALOG_EMPTY", "Datalog query must not be empty"));
    }
    if trimmed.len() > MAX_DATALOG_BYTES {
        return Err(diag(
            "DATALOG_TOO_LARGE",
            format!("Datalog query exceeds {MAX_DATALOG_BYTES} bytes"),
        ));
    }
    if contains_forbidden_clojure_form(trimmed) {
        return Err(diag(
            "VIEW_LAMBDA_FORBIDDEN",
            "Clojure :view lambdas and anonymous functions are permanently forbidden in Sharbh",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("not-join") && lower.contains("ancestor") {
        return Err(diag(
            "DATALOG_UNSTRATIFIED_NEGATION",
            "cyclic negation around recursive ancestor rules is rejected",
        ));
    }

    let preset = parse_preset(trimmed);
    let where_idx = lower.find(":where").ok_or_else(|| {
        diag(
            "DATALOG_MISSING_WHERE",
            "Datalog query requires a :where section",
        )
    })?;
    let after_where = &trimmed[where_idx + ":where".len()..];
    let after_lower = after_where.to_ascii_lowercase();
    let body = match after_lower.find("#+end_query") {
        Some(end_idx) => &after_where[..end_idx],
        None => after_where,
    }
    .trim();
    let open_brackets_before_where = count_unclosed_brackets(&trimmed[..where_idx]);
    let mut stop_at = body.len();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (byte_idx, ch) in body.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '[' | '(' => depth += 1,
            ']' if depth == 0 && open_brackets_before_where > 0 => {
                stop_at = byte_idx;
                break;
            }
            ']' | ')' => depth = depth.saturating_sub(1),
            '}' if depth == 0 => {
                stop_at = byte_idx;
                break;
            }
            ':' if depth == 0 => {
                let tail = body[byte_idx..].to_ascii_lowercase();
                if tail.starts_with(":result-preset")
                    || tail.starts_with(":title")
                    || tail.starts_with(":inputs")
                    || tail.starts_with(":rules")
                    || tail.starts_with(":collapsed")
                {
                    stop_at = byte_idx;
                    break;
                }
            }
            _ => {}
        }
    }
    let where_slice = &body[..stop_at];
    let groups = extract_groups(where_slice)?;
    if groups.is_empty() {
        return Err(diag("DATALOG_EMPTY", ":where contains no clauses"));
    }

    let mut max_strata = 1usize;
    let mut joins = 0usize;
    let mut clause_count = 0usize;
    let mut rec_depth = 0u8;
    let clauses = parse_where_groups(
        &groups,
        0,
        &mut max_strata,
        &mut joins,
        &mut clause_count,
        &mut rec_depth,
    )?;
    if clauses.is_empty() {
        return Err(diag(
            "DATALOG_EMPTY",
            ":where produced no filterable clauses",
        ));
    }

    Ok(DatalogPlan {
        preset,
        clauses,
        joins_used: u8::try_from(joins).unwrap_or(u8::MAX),
        strata_used: u8::try_from(max_strata).unwrap_or(u8::MAX),
        recursive_depth: rec_depth,
    })
}

fn compile_clause(clause: &DatalogClause, params: &mut Vec<Value>) -> String {
    match clause {
        DatalogClause::Marker(m) => {
            params.push(Value::Text(m.clone()));
            format!("b.task_state = ?{}", params.len())
        }
        DatalogClause::Priority(p) => {
            params.push(Value::Integer(i64::from(*p)));
            format!("b.priority = ?{}", params.len())
        }
        DatalogClause::Page(slug) => {
            params.push(Value::Text(slug.clone()));
            format!("LOWER(p.slug) = ?{}", params.len())
        }
        DatalogClause::Ref(target) => {
            params.push(Value::Text(target.clone()));
            let p_idx = params.len();
            format!(
                "EXISTS (SELECT 1 FROM graph_links gl WHERE gl.vault_id = b.vault_id AND gl.src_block_id = b.block_id AND gl.dst_kind IN ('page','tag','alias') AND LOWER(gl.dst_key) = ?{p_idx})"
            )
        }
        DatalogClause::HasProperty(key) => {
            params.push(Value::Text(key.clone()));
            let p_idx = params.len();
            format!(
                "EXISTS (SELECT 1 FROM graph_props gp WHERE gp.vault_id = b.vault_id AND gp.block_id = b.block_id AND LOWER(gp.prop_key) = ?{p_idx})"
            )
        }
        DatalogClause::PropertyEq { key, value } => {
            params.push(Value::Text(key.clone()));
            let k_idx = params.len();
            params.push(Value::Text(value.clone()));
            let v_idx = params.len();
            format!(
                "EXISTS (SELECT 1 FROM graph_props gp WHERE gp.vault_id = b.vault_id AND gp.block_id = b.block_id AND LOWER(gp.prop_key) = ?{k_idx} AND LOWER(COALESCE(gp.text_val, '')) = LOWER(?{v_idx}))"
            )
        }
        DatalogClause::Ancestor {
            max_depth,
            target_slug,
            target_uuid,
        } => {
            params.push(Value::Integer(i64::from(*max_depth)));
            let d_idx = params.len();
            if let Some(uuid) = target_uuid {
                params.push(Value::Text(uuid.clone()));
                let u_idx = params.len();
                format!(
                    "EXISTS (SELECT 1 FROM anc a JOIN graph_blocks ab ON ab.block_id = a.parent_id AND ab.vault_id = b.vault_id WHERE a.block_id = b.block_id AND a.depth <= ?{d_idx} AND ab.explicit_uuid = ?{u_idx})"
                )
            } else if let Some(slug) = target_slug {
                params.push(Value::Text(slug.clone()));
                let s_idx = params.len();
                format!(
                    "EXISTS (SELECT 1 FROM anc a JOIN graph_blocks ab ON ab.block_id = a.parent_id AND ab.vault_id = b.vault_id JOIN graph_pages ap ON ap.page_id = ab.page_id WHERE a.block_id = b.block_id AND a.depth <= ?{d_idx} AND LOWER(ap.slug) = ?{s_idx})"
                )
            } else {
                format!(
                    "EXISTS (SELECT 1 FROM anc a WHERE a.block_id = b.block_id AND a.depth <= ?{d_idx} AND a.parent_id IS NOT NULL)"
                )
            }
        }
        DatalogClause::Not(inner) => {
            let parts: Vec<String> = inner.iter().map(|c| compile_clause(c, params)).collect();
            format!("NOT ({})", parts.join(" AND "))
        }
    }
}

/// Executes a bounded stratified `#+BEGIN_QUERY` Datalog query on a read-only guarded connection.
pub fn execute_datalog_query(
    idx: &SqliteSearchIndex,
    vault_id: &[u8; 32],
    req: &GraphDatalogQueryReq,
) -> Result<GraphDatalogQueryResp, IndexError> {
    let rev = next_graph_rev(idx, vault_id)?;
    let fallback_preset = req.preset.unwrap_or(DatalogResultPreset::Table);
    let plan = match parse_datalog_query(&req.query_expr) {
        Ok(p) => p,
        Err(diagnostic) => {
            return Ok(GraphDatalogQueryResp {
                graph_rev: rev,
                preset: fallback_preset,
                strata_used: 0,
                joins_used: 0,
                recursive_depth: 0,
                rows: Vec::new(),
                total_count: 0,
                next_cursor: None,
                has_more: false,
                cas_overflow_digest: None,
                diagnostic: Some(diagnostic),
            });
        }
    };

    let preset = req.preset.unwrap_or(plan.preset);
    let row_cap = usize::try_from(
        req.limit
            .clamp(1, u32::try_from(MAX_DATALOG_ROWS).unwrap_or(1_000)),
    )
    .unwrap_or(100);

    let mut params: Vec<Value> = vec![Value::Blob(vault_id.to_vec())];
    let cte = if plan.recursive_depth > 0 {
        params.push(Value::Integer(i64::from(plan.recursive_depth)));
        let depth_idx = params.len();
        format!(
            "WITH RECURSIVE anc(block_id, parent_id, depth) AS (\
                SELECT b0.block_id, b0.parent_id, 1 FROM graph_blocks b0 WHERE b0.vault_id = ?1 \
                UNION ALL \
                SELECT a.block_id, p0.parent_id, a.depth + 1 \
                FROM anc a JOIN graph_blocks p0 ON p0.block_id = a.parent_id AND p0.vault_id = ?1 \
                WHERE a.parent_id IS NOT NULL AND a.depth < ?{depth_idx}\
            ) "
        )
    } else {
        String::new()
    };

    let predicates: Vec<String> = plan
        .clauses
        .iter()
        .map(|c| compile_clause(c, &mut params))
        .collect();
    let where_tail = if predicates.is_empty() {
        String::new()
    } else {
        format!(" AND {}", predicates.join(" AND "))
    };
    params.push(Value::Integer(i64::try_from(row_cap + 1).unwrap_or(1_001)));
    let limit_idx = params.len();

    let sql = format!(
        "{cte}SELECT p.slug, p.rel_path, b.ord, b.body_redacted, b.task_state, b.priority, b.due_ns, b.trust_rank \
         FROM graph_blocks b \
         JOIN graph_pages p ON p.page_id = b.page_id \
         WHERE b.vault_id = ?1{where_tail} \
         ORDER BY p.slug ASC, b.ord ASC \
         LIMIT ?{limit_idx}"
    );

    let mut conn = idx.lock_conn()?;
    attach_readonly_guards_recursive(&mut conn)?;
    let query_res = (|| -> Result<Vec<GraphQueryRow>, IndexError> {
        let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
        let iter = stmt
            .query_map(params_from_iter(params.iter()), |row| {
                let rank_i64: i64 = row.get(7)?;
                let prio: Option<i64> = row.get(5)?;
                Ok(GraphQueryRow {
                    slug: row.get(0)?,
                    rel_path: row.get(1)?,
                    ord: u32::try_from(row.get::<_, i64>(2)?.max(0)).unwrap_or(0),
                    body_redacted: row.get(3)?,
                    task_state: row.get(4)?,
                    priority: prio.and_then(|v| u8::try_from(v).ok()),
                    due_ns: row.get(6)?,
                    trust_rank: trust_rank_val(rank_i64),
                })
            })
            .map_err(storage_err)?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item.map_err(storage_err)?);
        }
        Ok(out)
    })();
    clear_readonly_guards(&mut conn);
    let mut rows = query_res?;

    let has_more = rows.len() > row_cap;
    if has_more {
        rows.truncate(row_cap);
    }
    let total_count = u64::try_from(rows.len()).unwrap_or(0);
    if preset == DatalogResultPreset::Count {
        rows.clear();
    }

    Ok(GraphDatalogQueryResp {
        graph_rev: rev,
        preset,
        strata_used: plan.strata_used,
        joins_used: plan.joins_used,
        recursive_depth: plan.recursive_depth,
        rows,
        total_count,
        next_cursor: None,
        has_more,
        cas_overflow_digest: None,
        diagnostic: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::index_vault_text;
    use srx_onnx::OfflineEmbedder;
    use srx_proto::TrustRank;
    use std::sync::Arc;

    fn seed_vault() -> (SqliteSearchIndex, [u8; 32]) {
        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open: {e}"));
        let vault_id = *blake3::hash(b"datalog-test-vault").as_bytes();
        let arch = "- TODO [#A] Ship Datalog engine [[core]]\n  id:: root-uuid-1\n  owner:: sarvex\n  - TODO Nested subtask\n";
        let notes = "- DONE Old note [[archive]]\n";
        index_vault_text(
            &idx,
            &vault_id,
            "pages/arch.md",
            true,
            arch,
            1,
            *blake3::hash(arch.as_bytes()).as_bytes(),
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index arch: {e}"));
        index_vault_text(
            &idx,
            &vault_id,
            "pages/notes.md",
            true,
            notes,
            2,
            *blake3::hash(notes.as_bytes()).as_bytes(),
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index notes: {e}"));
        (idx, vault_id)
    }

    #[test]
    fn stratified_datalog_multi_join_negation_and_count_preset() {
        let (idx, vault_id) = seed_vault();
        let q = "#+BEGIN_QUERY { :query [:find (pull ?b [*]) :where [?b :block/marker \"TODO\"] [?b :block/refs ?r] [?r :block/name \"core\"] [?b :block/properties ?props] [(get ?props :owner) \"sarvex\"] (not [?b :block/marker \"DONE\"])] :result-preset :table } #+END_QUERY";
        let resp = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: q.to_owned(),
                preset: None,
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("exec: {e}"));
        assert!(resp.diagnostic.is_none());
        assert_eq!(resp.strata_used, 2);
        assert_eq!(resp.rows.len(), 1);
        assert_eq!(resp.total_count, 1);

        let count_resp = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: q.to_owned(),
                preset: Some(DatalogResultPreset::Count),
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("count: {e}"));
        assert!(count_resp.rows.is_empty());
        assert_eq!(count_resp.total_count, 1);
    }

    #[test]
    fn recursive_ancestor_cte_respects_depth_cap() {
        let (idx, vault_id) = seed_vault();
        let q = "#+BEGIN_QUERY { :query [:find ?b :where (ancestor ?b \"root-uuid-1\" 4)] } #+END_QUERY";
        let resp = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: q.to_owned(),
                preset: None,
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("anc: {e}"));
        assert!(resp.diagnostic.is_none());
        assert_eq!(resp.recursive_depth, 4);
        assert_eq!(resp.rows.len(), 1);
        assert!(resp.rows[0].body_redacted.contains("Nested subtask"));
    }

    #[test]
    fn rejects_view_lambda_oversized_too_many_joins_cyclic_negation_and_sqli() {
        let (idx, vault_id) = seed_vault();
        let view = parse_datalog_query(":where [?b :block/marker \"TODO\"] :view (fn [r] r)");
        assert_eq!(
            view.err().map(|d| d.code),
            Some("VIEW_LAMBDA_FORBIDDEN".to_owned())
        );

        let big = format!(
            ":where [?b :block/marker \"{}\"]",
            "A".repeat(MAX_DATALOG_BYTES)
        );
        assert_eq!(
            parse_datalog_query(&big).err().map(|d| d.code),
            Some("DATALOG_TOO_LARGE".to_owned())
        );

        let many_joins = ":where [?b :block/refs \"a\"] [?b :block/refs \"b\"] [?b :block/refs \"c\"] [?b :block/refs \"d\"] [?b :block/refs \"e\"] [?b :block/refs \"f\"] [?b :block/refs \"g\"]";
        assert_eq!(
            parse_datalog_query(many_joins).err().map(|d| d.code),
            Some("DATALOG_TOO_MANY_JOINS".to_owned())
        );

        let cyc = ":where (not (ancestor ?b \"root-uuid-1\"))";
        assert!(parse_datalog_query(cyc).is_ok());
        let nested_cyc = ":where (not (not (ancestor ?b \"root-uuid-1\")))";
        assert_eq!(
            parse_datalog_query(nested_cyc).err().map(|d| d.code),
            Some("DATALOG_UNSTRATIFIED_NEGATION".to_owned())
        );

        let sqli = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: ":where [?b :block/page \"arch' OR '1'='1\"]".to_owned(),
                preset: None,
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("sqli: {e}"));
        assert!(sqli.rows.is_empty());
    }

    #[test]
    fn batch_ax_hardens_parser_lambdas_empty_negation_clauses_and_ancestor_hops() {
        for bad_fn in [
            ":where [?b :block/marker \"TODO\"] (fn[r] r)",
            ":where [?b :block/marker \"TODO\"] (fn\n[r] r)",
            ":where [?b :block/marker \"TODO\"] (eval 1)",
        ] {
            assert_eq!(
                parse_datalog_query(bad_fn).err().map(|d| d.code),
                Some("VIEW_LAMBDA_FORBIDDEN".to_owned()),
                "expected VIEW_LAMBDA_FORBIDDEN for {bad_fn:?}"
            );
        }

        // Quoted value containing `:view` and `}` after escaped quote parses cleanly.
        let quoted_ok = r#"#+begin_query { :where [?b :block/properties ?p] [(get ?p :note) "my:view \"}\" end"] :RESULT-PRESET :list } #+end_query"#;
        let plan = parse_datalog_query(quoted_ok)
            .unwrap_or_else(|e| panic!("quoted query should parse: {e:?}"));
        assert_eq!(plan.clauses.len(), 1);
        assert_eq!(plan.preset, DatalogResultPreset::List);

        for bad_syntax in [
            ":where [?b :block/marker \"TODO\"] ]",
            ":where [?b :block/marker \"TODO\"] trailing",
            ":where [?b :block/marker \"unterminated]",
            ":where (not [?b :block/properties ?p])",
        ] {
            assert_eq!(
                parse_datalog_query(bad_syntax).err().map(|d| d.code),
                Some("DATALOG_SYNTAX".to_owned()),
                "expected DATALOG_SYNTAX for {bad_syntax:?}"
            );
        }
        assert_eq!(
            parse_datalog_query(":where [?b :block/properties ?p]")
                .err()
                .map(|d| d.code),
            Some("DATALOG_EMPTY".to_owned())
        );

        let too_many_clauses = format!(
            ":where {}",
            "[?b :block/marker \"TODO\"] ".repeat(MAX_DATALOG_CLAUSES + 1)
        );
        assert_eq!(
            parse_datalog_query(&too_many_clauses).err().map(|d| d.code),
            Some("DATALOG_TOO_MANY_CLAUSES".to_owned())
        );

        for bad_depth in [
            ":where (ancestor ?b \"root-uuid-1\" 0)",
            ":where (ancestor ?b \"root-uuid-1\" 9)",
            ":where (ancestor ?b \"root-uuid-1\" \"bad\")",
        ] {
            assert_eq!(
                parse_datalog_query(bad_depth).err().map(|d| d.code),
                Some("DATALOG_INVALID_DEPTH".to_owned()),
                "expected DATALOG_INVALID_DEPTH for {bad_depth:?}"
            );
        }

        // Verify strict hop bounds on a 3-level hierarchy: root -> child -> grandchild.
        let idx = SqliteSearchIndex::open_in_memory(Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open: {e}"));
        let vault_id = *blake3::hash(b"datalog-hops-vault").as_bytes();
        let doc = "- Root\n  id:: root-uuid-1\n  - Child\n    - Grandchild\n";
        index_vault_text(
            &idx,
            &vault_id,
            "pages/tree.md",
            true,
            doc,
            1,
            *blake3::hash(doc.as_bytes()).as_bytes(),
            TrustRank::RepoUnverified,
        )
        .unwrap_or_else(|e| panic!("index: {e}"));
        let d1 = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: ":where (ancestor ?b \"root-uuid-1\" 1)".to_owned(),
                preset: None,
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("d1: {e}"));
        assert_eq!(d1.rows.len(), 1);
        assert!(d1.rows[0].body_redacted.contains("Child"));

        let d2 = execute_datalog_query(
            &idx,
            &vault_id,
            &GraphDatalogQueryReq {
                vault_root: "/v".to_owned(),
                query_expr: ":where (ancestor ?b \"root-uuid-1\" 2)".to_owned(),
                preset: None,
                limit: 50,
                cursor: None,
            },
        )
        .unwrap_or_else(|e| panic!("d2: {e}"));
        assert_eq!(d2.rows.len(), 2);
    }
}
