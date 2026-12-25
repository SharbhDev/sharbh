//! Multi-channel scholarly discovery and resolution using `curl` subprocesses.

use crate::json::{JsonValue, append_jsonl};
use crate::model::{RECEIPT_SCHEMA, RECEIPTS_REL_PATH, now_utc_iso};
use crate::policy::record_ledger_consultation;
use crate::sha256::{digest_id_set, sha256_hex};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_ARXIV_ATOM_ENTRIES: usize = 1_000;
const MAX_ARXIV_AUTHORS: usize = 256;
const MAX_STDERR_BYTES: u64 = 64 * 1024;
const CURL_QUERY_TIMEOUT: Duration = Duration::from_secs(35);

fn drain_pipe_capped<R: std::io::Read>(
    mut reader: R,
    cap: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let rem = cap_usize.saturating_sub(buf.len());
        if rem > 0 {
            let take = n.min(rem);
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((buf, truncated))
}

struct BoundedCommandOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
}

fn run_command_output_bounded(
    cmd: &mut Command,
    max_stdout: u64,
    max_stderr: u64,
    timeout: Duration,
    label: &str,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to execute {label}: {e}"))?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{label} stdout pipe unavailable"));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{label} stderr pipe unavailable"));
    };

    let stdout_handle = thread::spawn(move || drain_pipe_capped(stdout_pipe, max_stdout));
    let stderr_handle = thread::spawn(move || drain_pipe_capped(stderr_pipe, max_stderr));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "{label} timed out after {}s",
                        timeout.as_secs().max(1)
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("failed waiting on {label}: {e}"));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")))
        .map_err(|e| format!("failed reading {label} stdout: {e}"))?;
    let (stderr, _) = stderr_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stderr reader panicked")))
        .map_err(|e| format!("failed reading {label} stderr: {e}"))?;

    Ok(BoundedCommandOutput {
        status,
        stdout,
        stdout_truncated,
        stderr,
    })
}

fn validate_query_input(val: &str, label: &str) -> Result<(), String> {
    if val
        .chars()
        .any(|c| c.is_control() || crate::fetch::is_invisible_format(c))
    {
        return Err(format!(
            "invalid control or invisible characters in {label}"
        ));
    }
    Ok(())
}

const USER_AGENT: &str = concat!(
    "SharbhResearch/",
    env!("CARGO_PKG_VERSION"),
    " (mailto:sarvex.jatasra@gmail.com)"
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaper {
    pub canonical_id: String,
    pub pinned_id: String,
    pub channel: String,
    pub title: String,
    pub authors: Vec<String>,
    pub published: String,
    pub venue: String,
    pub primary_category: String,
    pub abs_url: String,
    pub pdf_url: Option<String>,
    pub doi: Option<String>,
    pub summary_raw: String,
}

impl ResolvedPaper {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::empty_object();
        obj.set("canonical_id", JsonValue::String(self.canonical_id.clone()));
        obj.set("pinned_id", JsonValue::String(self.pinned_id.clone()));
        obj.set("channel", JsonValue::String(self.channel.clone()));
        obj.set("title", JsonValue::String(self.title.clone()));
        obj.set("authors", JsonValue::string_array(&self.authors));
        obj.set("published", JsonValue::String(self.published.clone()));
        obj.set("venue", JsonValue::String(self.venue.clone()));
        obj.set(
            "primary_category",
            JsonValue::String(self.primary_category.clone()),
        );
        obj.set("abs_url", JsonValue::String(self.abs_url.clone()));
        obj.set("pdf_url", JsonValue::opt_string(self.pdf_url.as_deref()));
        obj.set("doi", JsonValue::opt_string(self.doi.as_deref()));
        obj.set("summary_raw", JsonValue::String(self.summary_raw.clone()));
        obj
    }
}

#[derive(Debug, Clone)]
pub struct ReceiptInput {
    pub domain: String,
    pub substrate: String,
    pub substrate_kind: String,
    pub substrate_tier: String,
    pub canonical_identity_resolved: String,
    pub endpoint: String,
    pub query_verbatim: String,
    pub date_bounds: String,
    pub http_status: i64,
    pub records_returned: usize,
    pub records_admitted: usize,
    pub records_rejected: usize,
    pub dedup_dropped: usize,
    pub result_ids: Vec<String>,
    pub update_method: String,
    pub exhaustion: String,
    pub stop_reason: Option<String>,
}

pub fn append_receipt(root: &Path, input: &ReceiptInput) -> Result<String, String> {
    let instant = now_utc_iso();
    let digest = digest_id_set(&input.result_ids);
    let id_seed = format!(
        "{}|{}|{}|{}",
        instant, input.substrate, input.query_verbatim, digest
    );
    let receipt_id = format!("rcpt-{}", &sha256_hex(id_seed.as_bytes())[..12]);

    let mut obj = JsonValue::empty_object();
    obj.set("schema", JsonValue::String(RECEIPT_SCHEMA.to_owned()));
    obj.set("receipt_id", JsonValue::String(receipt_id.clone()));
    obj.set("instant_utc", JsonValue::String(instant));
    obj.set("domain", JsonValue::String(input.domain.clone()));
    obj.set("substrate", JsonValue::String(input.substrate.clone()));
    obj.set(
        "substrate_kind",
        JsonValue::String(input.substrate_kind.clone()),
    );
    obj.set(
        "substrate_tier",
        JsonValue::String(input.substrate_tier.clone()),
    );
    obj.set(
        "canonical_identity_resolved",
        JsonValue::String(input.canonical_identity_resolved.clone()),
    );
    obj.set("transport", JsonValue::String("https".to_owned()));
    obj.set("endpoint", JsonValue::String(input.endpoint.clone()));
    obj.set(
        "query_verbatim",
        JsonValue::String(input.query_verbatim.clone()),
    );
    obj.set("date_bounds", JsonValue::String(input.date_bounds.clone()));
    obj.set("http_status", JsonValue::Int(input.http_status));
    obj.set(
        "records_returned",
        JsonValue::Int(input.records_returned as i64),
    );
    obj.set(
        "records_admitted",
        JsonValue::Int(input.records_admitted as i64),
    );
    obj.set(
        "records_rejected",
        JsonValue::Int(input.records_rejected as i64),
    );
    obj.set("dedup_dropped", JsonValue::Int(input.dedup_dropped as i64));
    obj.set("result_set_digest", JsonValue::String(digest));
    obj.set(
        "update_method",
        JsonValue::String(input.update_method.clone()),
    );
    obj.set("exhaustion", JsonValue::String(input.exhaustion.clone()));
    obj.set(
        "stop_reason",
        JsonValue::opt_string(input.stop_reason.as_deref()),
    );

    append_jsonl(&root.join(RECEIPTS_REL_PATH), &obj)?;
    Ok(receipt_id)
}

fn curl_get(url: &str) -> Result<(i64, String), String> {
    crate::fetch::validate_fetch_url(url)?;
    let max_out = crate::fetch::MAX_RESEARCH_DOC_BYTES;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "-sS",
        "-L",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "5",
        "--max-filesize",
        "16777216",
        "--max-time",
        "30",
        "-A",
        USER_AGENT,
        "-w",
        "\n%{http_code}",
        "--",
        url,
    ]);
    let out = run_command_output_bounded(
        &mut cmd,
        max_out,
        MAX_STDERR_BYTES,
        CURL_QUERY_TIMEOUT,
        "curl",
    )?;
    if out.stdout_truncated {
        return Err(format!("curl response exceeded {max_out} bytes for {url}"));
    }
    if !out.status.success() {
        let stderr = crate::fetch::sanitize_terminal_text(&String::from_utf8_lossy(&out.stderr));
        return Err(format!("curl failed for {url}: {}", stderr.trim()));
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let Some((body, code_str)) = raw.rsplit_once('\n') else {
        return Err(format!("unexpected curl response framing for {url}"));
    };
    let http_status = code_str.trim().parse::<i64>().unwrap_or(0);
    if !(200..=299).contains(&http_status) {
        return Err(format!("HTTP {http_status} for {url}"));
    }
    Ok((http_status, body.to_owned()))
}

pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                let hi = (byte >> 4) & 0x0f;
                let lo = byte & 0x0f;
                out.push(hex_digit(hi));
                out.push(hex_digit(lo));
            }
        }
    }
    out
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'a' + (n - 10)) as char,
    }
}

pub fn query_arxiv(
    root: &Path,
    query: &str,
    domain: &str,
    max_results: usize,
    sort_by: &str,
) -> Result<(Vec<ResolvedPaper>, String), String> {
    validate_query_input(query, "query")?;
    validate_query_input(domain, "domain")?;
    let sort_param = match sort_by {
        "date" => "submittedDate",
        _ => "relevance",
    };
    let endpoint = format!(
        "https://export.arxiv.org/api/query?search_query={}&start=0&max_results={max_results}&sortBy={sort_param}&sortOrder=descending",
        url_encode(query)
    );
    let (status, xml) = match curl_get(&endpoint) {
        Ok(res) => res,
        Err(err) => {
            let is_rl = err.contains("HTTP 429");
            let _ = append_receipt(
                root,
                &ReceiptInput {
                    domain: domain.to_owned(),
                    substrate: "arxiv".to_owned(),
                    substrate_kind: "database".to_owned(),
                    substrate_tier: "T1".to_owned(),
                    canonical_identity_resolved: "export.arxiv.org/api/query".to_owned(),
                    endpoint: "https://export.arxiv.org/api/query".to_owned(),
                    query_verbatim: query.to_owned(),
                    date_bounds: "all".to_owned(),
                    http_status: if is_rl { 429 } else { 0 },
                    records_returned: 0,
                    records_admitted: 0,
                    records_rejected: 0,
                    dedup_dropped: 0,
                    result_ids: Vec::new(),
                    update_method: "query".to_owned(),
                    exhaustion: "unexhausted".to_owned(),
                    stop_reason: Some(if is_rl {
                        "rate-limited".to_owned()
                    } else {
                        "transport-error".to_owned()
                    }),
                },
            );
            return Err(err);
        }
    };
    let papers = parse_arxiv_atom(&xml);
    let ids: Vec<String> = papers.iter().map(|p| p.canonical_id.clone()).collect();
    let receipt_id = append_receipt(
        root,
        &ReceiptInput {
            domain: domain.to_owned(),
            substrate: "arxiv".to_owned(),
            substrate_kind: "database".to_owned(),
            substrate_tier: "T1".to_owned(),
            canonical_identity_resolved: "export.arxiv.org/api/query".to_owned(),
            endpoint: "https://export.arxiv.org/api/query".to_owned(),
            query_verbatim: query.to_owned(),
            date_bounds: "all".to_owned(),
            http_status: status,
            records_returned: papers.len(),
            records_admitted: 0,
            records_rejected: 0,
            dedup_dropped: 0,
            result_ids: ids,
            update_method: "query".to_owned(),
            exhaustion: "exhausted".to_owned(),
            stop_reason: None,
        },
    )?;
    let _ = record_ledger_consultation(root, "arxiv-listing", query);
    Ok((papers, receipt_id))
}

pub fn resolve_arxiv_ids(
    root: &Path,
    ids: &[String],
    domain: &str,
) -> Result<(Vec<ResolvedPaper>, String), String> {
    validate_query_input(domain, "domain")?;
    for id in ids {
        validate_query_input(id, "arxiv id")?;
    }
    let joined = ids.join(",");
    let endpoint = format!(
        "https://export.arxiv.org/api/query?id_list={}&max_results={}",
        url_encode(&joined),
        ids.len().max(1)
    );
    let (status, xml) = curl_get(&endpoint)?;
    let papers = parse_arxiv_atom(&xml);
    let resolved_ids: Vec<String> = papers.iter().map(|p| p.canonical_id.clone()).collect();
    let receipt_id = append_receipt(
        root,
        &ReceiptInput {
            domain: domain.to_owned(),
            substrate: "arxiv".to_owned(),
            substrate_kind: "database".to_owned(),
            substrate_tier: "T1".to_owned(),
            canonical_identity_resolved: "export.arxiv.org/api/query".to_owned(),
            endpoint: "https://export.arxiv.org/api/query".to_owned(),
            query_verbatim: format!("id_list={joined}"),
            date_bounds: "pinned".to_owned(),
            http_status: status,
            records_returned: papers.len(),
            records_admitted: 0,
            records_rejected: 0,
            dedup_dropped: 0,
            result_ids: resolved_ids,
            update_method: "resolve".to_owned(),
            exhaustion: "exhausted".to_owned(),
            stop_reason: None,
        },
    )?;
    let _ = record_ledger_consultation(root, "arxiv-versioned", &joined);
    Ok((papers, receipt_id))
}

pub fn query_openalex(
    root: &Path,
    query: &str,
    domain: &str,
    per_page: usize,
) -> Result<(Vec<ResolvedPaper>, String), String> {
    validate_query_input(query, "query")?;
    validate_query_input(domain, "domain")?;
    let endpoint = format!(
        "https://api.openalex.org/works?search={}&per-page={per_page}&mailto=sarvex.jatasra@gmail.com",
        url_encode(query)
    );
    let (status, body) = curl_get(&endpoint)?;
    let json = JsonValue::parse(&body)?;
    let mut papers = Vec::new();
    for work in json.get_array("results").unwrap_or(&[]) {
        if let Some(p) = parse_openalex_work(work) {
            papers.push(p);
        }
    }
    let ids: Vec<String> = papers.iter().map(|p| p.canonical_id.clone()).collect();
    let receipt_id = append_receipt(
        root,
        &ReceiptInput {
            domain: domain.to_owned(),
            substrate: "openalex".to_owned(),
            substrate_kind: "citation-index".to_owned(),
            substrate_tier: "T1".to_owned(),
            canonical_identity_resolved: "api.openalex.org/works".to_owned(),
            endpoint: "https://api.openalex.org/works".to_owned(),
            query_verbatim: query.to_owned(),
            date_bounds: "all".to_owned(),
            http_status: status,
            records_returned: papers.len(),
            records_admitted: 0,
            records_rejected: 0,
            dedup_dropped: 0,
            result_ids: ids,
            update_method: "query".to_owned(),
            exhaustion: "exhausted".to_owned(),
            stop_reason: None,
        },
    )?;
    let _ = record_ledger_consultation(root, "openalex-query", query);
    Ok((papers, receipt_id))
}

pub fn resolve_crossref_doi(
    root: &Path,
    doi: &str,
    domain: &str,
) -> Result<(ResolvedPaper, String), String> {
    validate_query_input(doi, "doi")?;
    validate_query_input(domain, "domain")?;
    let clean = doi
        .trim()
        .trim_start_matches("https://doi.org/")
        .trim_start_matches("http://dx.doi.org/")
        .trim_start_matches("doi:");
    let endpoint = format!("https://api.crossref.org/works/{}", url_encode(clean));
    let (status, body) = curl_get(&endpoint)?;
    let json = JsonValue::parse(&body)?;
    let msg = json
        .get("message")
        .ok_or_else(|| "CrossRef response missing `message`".to_owned())?;
    let title = msg
        .get_array("title")
        .and_then(|a| a.first())
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    let venue = msg
        .get_array("container-title")
        .and_then(|a| a.first())
        .and_then(JsonValue::as_str)
        .unwrap_or("CrossRef")
        .to_owned();
    let mut authors = Vec::new();
    for a in msg.get_array("author").unwrap_or(&[]) {
        let given = a.get_str("given").unwrap_or("");
        let family = a.get_str("family").unwrap_or("");
        let full = format!("{given} {family}").trim().to_owned();
        if !full.is_empty() {
            authors.push(full);
        }
    }
    let published = extract_crossref_date(msg);
    let url = msg
        .get_str("URL")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("https://doi.org/{clean}"));
    let canonical_id = format!("doi:{clean}");
    let paper = ResolvedPaper {
        canonical_id: canonical_id.clone(),
        pinned_id: clean.to_owned(),
        channel: "doi".to_owned(),
        title: normalize_ws(&title),
        authors,
        published,
        venue: normalize_ws(&venue),
        primary_category: "crossref".to_owned(),
        abs_url: url,
        pdf_url: None,
        doi: Some(clean.to_owned()),
        summary_raw: String::new(),
    };
    let receipt_id = append_receipt(
        root,
        &ReceiptInput {
            domain: domain.to_owned(),
            substrate: "crossref".to_owned(),
            substrate_kind: "registry".to_owned(),
            substrate_tier: "T1".to_owned(),
            canonical_identity_resolved: "api.crossref.org/works".to_owned(),
            endpoint: "https://api.crossref.org/works".to_owned(),
            query_verbatim: format!("doi={clean}"),
            date_bounds: "pinned".to_owned(),
            http_status: status,
            records_returned: 1,
            records_admitted: 0,
            records_rejected: 0,
            dedup_dropped: 0,
            result_ids: vec![canonical_id],
            update_method: "resolve".to_owned(),
            exhaustion: "exhausted".to_owned(),
            stop_reason: None,
        },
    )?;
    let _ = record_ledger_consultation(root, "doi-published", clean);
    Ok((paper, receipt_id))
}

pub fn resolve_rfc(
    root: &Path,
    rfc_num: &str,
    domain: &str,
) -> Result<(ResolvedPaper, String), String> {
    validate_query_input(rfc_num, "rfc")?;
    validate_query_input(domain, "domain")?;
    let digits = rfc_num
        .trim()
        .trim_start_matches("rfc:")
        .trim_start_matches("RFC")
        .trim_start_matches("rfc");
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid RFC number: {rfc_num}"));
    }
    let endpoint = format!("https://www.rfc-editor.org/rfc/rfc{digits}.json");
    let (status, body) = curl_get(&endpoint)?;
    let json = JsonValue::parse(&body)?;
    let title = json.get_str("title").unwrap_or("").to_owned();
    let authors = json.get_string_vec("authors");
    let pub_date = json.get_str("pub_date").unwrap_or("").to_owned();
    let doi = json.get_opt_str("doi");
    let abstract_text = json.get_str("abstract").unwrap_or("").to_owned();
    let formats = json.get_string_vec("format");
    let pdf_url = if formats.iter().any(|f| f.eq_ignore_ascii_case("PDF")) {
        Some(format!("https://www.rfc-editor.org/rfc/rfc{digits}.pdf"))
    } else {
        None
    };
    let canonical_id = format!("rfc:{digits}");
    let paper = ResolvedPaper {
        canonical_id: canonical_id.clone(),
        pinned_id: format!("RFC{digits}"),
        channel: "ietf-rfc".to_owned(),
        title: normalize_ws(&title),
        authors,
        published: normalize_rfc_date(&pub_date),
        venue: "IETF RFC".to_owned(),
        primary_category: "standards".to_owned(),
        abs_url: format!("https://www.rfc-editor.org/rfc/rfc{digits}"),
        pdf_url,
        doi,
        summary_raw: normalize_ws(&abstract_text),
    };
    let receipt_id = append_receipt(
        root,
        &ReceiptInput {
            domain: domain.to_owned(),
            substrate: "ietf-rfc-editor".to_owned(),
            substrate_kind: "standards-body".to_owned(),
            substrate_tier: "T1".to_owned(),
            canonical_identity_resolved: "www.rfc-editor.org/rfc".to_owned(),
            endpoint: endpoint.clone(),
            query_verbatim: format!("rfc={digits}"),
            date_bounds: "pinned".to_owned(),
            http_status: status,
            records_returned: 1,
            records_admitted: 0,
            records_rejected: 0,
            dedup_dropped: 0,
            result_ids: vec![canonical_id],
            update_method: "resolve".to_owned(),
            exhaustion: "exhausted".to_owned(),
            stop_reason: None,
        },
    )?;
    let _ = record_ledger_consultation(root, "standards-rfc", &format!("rfc:{digits}"));
    Ok((paper, receipt_id))
}

fn extract_crossref_date(msg: &JsonValue) -> String {
    for field in ["published-print", "published-online", "issued", "created"] {
        if let Some(parts) = msg
            .get(field)
            .and_then(|d| d.get_array("date-parts"))
            .and_then(|a| a.first())
            .and_then(JsonValue::as_array)
        {
            let year = parts.first().and_then(as_i64).unwrap_or(0);
            if year > 0 {
                let month = parts.get(1).and_then(as_i64).unwrap_or(1);
                let day = parts.get(2).and_then(as_i64).unwrap_or(1);
                return format!("{year:04}-{month:02}-{day:02}");
            }
        }
    }
    "1970-01-01".to_owned()
}

fn as_i64(val: &JsonValue) -> Option<i64> {
    match val {
        JsonValue::Int(n) => Some(*n),
        JsonValue::Number(f) => Some(*f as i64),
        _ => None,
    }
}

fn normalize_rfc_date(raw: &str) -> String {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() == 2 {
        let month = match parts[0].to_ascii_lowercase().as_str() {
            "january" => "01",
            "february" => "02",
            "march" => "03",
            "april" => "04",
            "may" => "05",
            "june" => "06",
            "july" => "07",
            "august" => "08",
            "september" => "09",
            "october" => "10",
            "november" => "11",
            "december" => "12",
            _ => "01",
        };
        return format!("{}-{month}-01", parts[1]);
    }
    raw.to_owned()
}

fn parse_openalex_work(work: &JsonValue) -> Option<ResolvedPaper> {
    let title = normalize_ws(work.get_str("title")?);
    if title.is_empty() {
        return None;
    }
    let doi_raw = work.get_opt_str("doi");
    let doi = doi_raw.as_deref().map(|d| {
        d.trim_start_matches("https://doi.org/")
            .trim_start_matches("http://dx.doi.org/")
            .to_owned()
    });
    let oa_id = work
        .get_str("id")
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("unknown");
    let canonical_id = match &doi {
        Some(d) => format!("doi:{d}"),
        None => format!("openalex:{oa_id}"),
    };
    let pinned_id = doi.clone().unwrap_or_else(|| oa_id.to_owned());
    let mut authors = Vec::new();
    for a in work.get_array("authorships").unwrap_or(&[]) {
        if let Some(name) = a.get("author").and_then(|au| au.get_str("display_name")) {
            authors.push(name.to_owned());
        }
    }
    let published = work
        .get_str("publication_date")
        .unwrap_or("1970-01-01")
        .to_owned();
    let venue = work
        .get("primary_location")
        .and_then(|l| l.get("source"))
        .and_then(|s| s.get_str("display_name"))
        .unwrap_or("OpenAlex")
        .to_owned();
    let abs_url = doi_raw
        .clone()
        .or_else(|| work.get_opt_str("id"))
        .unwrap_or_default();
    let pdf_url = work
        .get("best_oa_location")
        .and_then(|l| l.get_opt_str("pdf_url"));

    Some(ResolvedPaper {
        canonical_id,
        pinned_id,
        channel: if doi.is_some() {
            "doi".to_owned()
        } else {
            "proceedings".to_owned()
        },
        title,
        authors,
        published,
        venue,
        primary_category: "openalex".to_owned(),
        abs_url,
        pdf_url,
        doi,
        summary_raw: String::new(),
    })
}

/// Parse an arXiv Atom XML response into `ResolvedPaper` entries.
pub fn parse_arxiv_atom(xml: &str) -> Vec<ResolvedPaper> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<entry>") {
        if out.len() >= MAX_ARXIV_ATOM_ENTRIES {
            break;
        }
        let after_start = &rest[start + "<entry>".len()..];
        let Some(end) = after_start.find("</entry>") else {
            break;
        };
        let entry = &after_start[..end];
        rest = &after_start[end + "</entry>".len()..];

        let id_url = extract_tag_text(entry, "id").unwrap_or_default();
        let pinned_id = id_url.rsplit('/').next().unwrap_or("").trim().to_owned();
        if pinned_id.is_empty() || id_url.contains("api/errors") {
            continue;
        }
        let bare_id = strip_arxiv_version(&pinned_id).to_owned();
        let title = normalize_ws(&decode_xml(
            &extract_tag_text(entry, "title").unwrap_or_default(),
        ));
        let summary_raw = normalize_ws(&decode_xml(
            &extract_tag_text(entry, "summary").unwrap_or_default(),
        ));
        let published_full = extract_tag_text(entry, "published").unwrap_or_default();
        let published = published_full
            .get(..10)
            .unwrap_or(&published_full)
            .to_owned();
        let mut authors = Vec::new();
        let mut arest = entry;
        while let Some(as_) = arest.find("<author>") {
            if authors.len() >= MAX_ARXIV_AUTHORS {
                break;
            }
            let a_after = &arest[as_ + "<author>".len()..];
            let Some(ae) = a_after.find("</author>") else {
                break;
            };
            let block = &a_after[..ae];
            if let Some(name) = extract_tag_text(block, "name") {
                authors.push(normalize_ws(&decode_xml(&name)));
            }
            arest = &a_after[ae + "</author>".len()..];
        }
        let primary_category = extract_attr(entry, "arxiv:primary_category", "term")
            .unwrap_or_else(|| "cs.AI".to_owned());
        let doi = extract_tag_text(entry, "arxiv:doi").map(|d| normalize_ws(&d));

        out.push(ResolvedPaper {
            canonical_id: format!("arxiv:{bare_id}"),
            pinned_id: pinned_id.clone(),
            channel: "arxiv".to_owned(),
            title,
            authors,
            published,
            venue: "arXiv".to_owned(),
            primary_category,
            abs_url: format!("https://arxiv.org/abs/{pinned_id}"),
            pdf_url: Some(format!("https://arxiv.org/pdf/{pinned_id}")),
            doi,
            summary_raw,
        });
    }
    out
}

pub fn strip_arxiv_version(id: &str) -> &str {
    if let Some(pos) = id.rfind('v') {
        let suffix = &id[pos + 1..];
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return &id[..pos];
        }
    }
    id
}

fn extract_tag_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let open_attr = format!("<{tag} ");
    let start_pos = if let Some(p) = block.find(&open) {
        p + open.len()
    } else {
        let p = block.find(&open_attr)?;
        let gt = block[p..].find('>')?;
        p + gt + 1
    };
    let close = format!("</{tag}>");
    let end_rel = block[start_pos..].find(&close)?;
    Some(block[start_pos..start_pos + end_rel].to_owned())
}

fn extract_attr(block: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag} ");
    let pos = block.find(&open)?;
    let end_tag = block[pos..].find('>')?;
    let slice = &block[pos..pos + end_tag];
    let needle = format!("{attr}=\"");
    let attr_start = slice.find(&needle)? + needle.len();
    let attr_end = slice[attr_start..].find('"')?;
    Some(slice[attr_start..attr_start + attr_end].to_owned())
}

fn is_safe_decoded_xml_char(ch: char) -> bool {
    if ch == '\0' {
        return false;
    }
    if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
        return false;
    }
    !crate::fetch::is_invisible_format(ch)
}

fn decode_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&ent[2..], 16)
                        && let Some(ch) = char::from_u32(code)
                        && is_safe_decoded_xml_char(ch)
                    {
                        out.push(ch);
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(code) = ent[1..].parse::<u32>()
                        && let Some(ch) = char::from_u32(code)
                        && is_safe_decoded_xml_char(ch)
                    {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn normalize_ws(input: &str) -> String {
    let parts: Vec<&str> = input.split_whitespace().collect();
    parts.join(" ")
}

#[cfg(test)]
mod bounded_query_tests {
    use super::{drain_pipe_capped, run_command_output_bounded};
    use std::io::Cursor;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn drain_pipe_capped_bounds_memory_and_flags_overflow() {
        let data = vec![b'x'; 20_000];
        let (buf, trunc) = drain_pipe_capped(Cursor::new(data), 1024)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(buf.len(), 1024);
        assert!(trunc);

        let (small, small_trunc) = drain_pipe_capped(Cursor::new(b"ok".to_vec()), 1024)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(small, b"ok");
        assert!(!small_trunc);
    }

    #[test]
    fn bounded_command_reaps_timed_out_child() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("5");
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping", "-n", "6", "127.0.0.1", ">NUL"]);
            c
        };
        let res = run_command_output_bounded(&mut cmd, 1024, 1024, Duration::from_millis(50), "t");
        assert!(res.is_err());
    }

    #[test]
    fn decode_xml_drops_control_bidi_and_unicode_tag_entities() {
        let raw = "Safe&#x20;Title&#x00;&#x1b;&#x202e;&#xE0061;&#X41;&#66;";
        assert_eq!(super::decode_xml(raw), "Safe TitleAB");
    }
}
