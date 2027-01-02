//! SSRF-guarded Html document fetch (`ADR-0057`).
//!
//! Fetch uses pinned IPs, `PreviewProxy` loopback routes, and the same SSRF
//! rules as link preview. JavaScript stays off. The body cap is `8 MiB`.

use crate::EgressTier;
use crate::cdp::{BrowserExecutionTier, OriginTierRouter};
use crate::html::MAX_HTML_BYTES;
use crate::preview::{
    LinkPreviewRequest, MAX_RESOLVED_IPS, MAX_URL_BYTES, extract_url_host, extract_url_origin,
    extract_url_port, validate_link_preview_request,
};
use crate::types::WebviewError;

use srx_sandbox::tls_dial::{build_rustls_client_config, connect_pinned_tls_to_addr};
use srx_sandbox::{DEFAULT_MAX_REDIRECTS, LoopbackPreviewProxy, PreviewProxy, check_ip_allowed};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Maximum HTTP response header bytes accepted on one Html hop.
pub const MAX_HTML_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const HTML_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
/// Upper bound on 1xx interim responses before the final response.
const MAX_HTTP_INTERIM_RESPONSES: usize = 8;

/// One Html fetch request after allowlist routing.
#[derive(Clone, Debug)]
pub struct HtmlFetchRequest {
    pub url: String,
    pub resolved_ips: Vec<IpAddr>,
    pub egress_tier: EgressTier,
    pub allow_lan_rfc1918: bool,
    pub cookie_header: Option<String>,
    pub user_agent: String,
}

/// One fetched Html document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlFetchOutcome {
    pub final_url: String,
    pub origin: String,
    pub status: u16,
    pub body: Vec<u8>,
    pub pinned_ip: Option<IpAddr>,
    pub via_preview_proxy: bool,
    pub redirect_count: usize,
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum FetchStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for FetchStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FetchStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

fn map_sandbox(err: srx_sandbox::SandboxError, target: &str) -> WebviewError {
    WebviewError::SsrfDenied {
        target: target.to_owned(),
        rule: err.to_string(),
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn is_html_content_type(raw: &str) -> bool {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.is_empty() || base == "text/html" || base == "application/xhtml+xml"
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn url_path_and_query(url: &str) -> Result<String, WebviewError> {
    let origin = extract_url_origin(url)?;
    let rest = url.get(origin.len()..).unwrap_or("");
    if rest.is_empty() {
        return Ok("/".to_owned());
    }
    let path = rest.split('#').next().unwrap_or(rest);
    if path.starts_with('/') {
        Ok(path.to_owned())
    } else {
        Ok(format!("/{path}"))
    }
}

fn scheme_of(url: &str) -> Result<String, WebviewError> {
    let origin = extract_url_origin(url)?;
    origin
        .split_once("://")
        .map(|(scheme, _)| scheme.to_owned())
        .ok_or_else(|| WebviewError::SsrfDenied {
            target: url.to_owned(),
            rule: "missing_url_scheme".to_owned(),
        })
}

/// Reports whether `reference` starts with an RFC 3986 scheme and a colon.
///
/// A `:` after the first `/`, `?`, or `#` is part of a relative reference, as in
/// `/login?next=https://host/`.
fn has_uri_scheme(reference: &str) -> bool {
    let Some((scheme, _)) = reference.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn resolve_redirect_url(base: &str, location: &str) -> Result<String, WebviewError> {
    if location.is_empty()
        || location.len() > MAX_URL_BYTES
        || location.contains('\\')
        || location
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::SsrfDenied {
            target: location.chars().take(128).collect(),
            rule: "invalid_redirect_location".to_owned(),
        });
    }
    if let Some(rest) = location.strip_prefix("//") {
        let scheme = scheme_of(base)?;
        let joined = format!("{scheme}://{rest}");
        extract_url_origin(&joined)?;
        return Ok(joined);
    }
    if has_uri_scheme(location) {
        extract_url_origin(location)?;
        return Ok(location.to_owned());
    }
    let origin = extract_url_origin(base)?;
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let base_path = url_path_and_query(base)?;
    let dir = match base_path.rsplit_once('/') {
        Some((prefix, _)) => prefix,
        None => "",
    };
    Ok(format!("{origin}{dir}/{location}"))
}

fn require_html_origin(router: &OriginTierRouter, url: &str) -> Result<(), WebviewError> {
    match router.route(url)? {
        BrowserExecutionTier::Html => Ok(()),
        _ => Err(WebviewError::HtmlRejected(
            "Html fetch requires an operator Html allowlist origin".to_owned(),
        )),
    }
}

async fn pin_hop_ips(
    url: &str,
    resolved_ips: &[IpAddr],
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<Vec<IpAddr>, WebviewError> {
    if resolved_ips.len() > MAX_RESOLVED_IPS {
        return Err(WebviewError::SsrfDenied {
            target: url.to_owned(),
            rule: format!("resolved_ips_exceeded_max_{MAX_RESOLVED_IPS}"),
        });
    }
    if !resolved_ips.is_empty() {
        for ip in resolved_ips {
            check_ip_allowed(*ip, egress_tier, allow_lan_rfc1918)
                .map_err(|e| map_sandbox(e, &ip.to_string()))?;
        }
        return Ok(resolved_ips.to_vec());
    }
    let host = extract_url_host(url)?;
    let port = extract_url_port(url)?;
    let addrs = srx_sandbox::tls_dial::resolve_and_pin_host_ips(
        &host,
        port,
        egress_tier,
        allow_lan_rfc1918,
    )
    .await
    .map_err(|e| map_sandbox(e, url))?;
    Ok(addrs.into_iter().map(|addr| addr.ip()).collect())
}

fn preview_leased_port(
    url: &str,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    now_ns: i64,
) -> Result<u16, WebviewError> {
    let host = extract_url_host(url)?;
    let Some(proxy) = preview_proxy else {
        return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
    };
    let routes = proxy
        .list_routes(now_ns)
        .map_err(|e| WebviewError::Storage(e.to_string()))?;
    routes
        .iter()
        .find(|route| route.loopback_host.eq_ignore_ascii_case(&host))
        .map(|route| route.leased_port)
        .ok_or_else(|| WebviewError::PreviewProxyRequired(url.to_owned()))
}

async fn connect_plain(addr: SocketAddr, url: &str) -> Result<TcpStream, WebviewError> {
    let stream = timeout(HTML_IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| WebviewError::HtmlRejected(format!("TCP connect timed out for {url}")))?
        .map_err(|e| WebviewError::HtmlRejected(format!("TCP connect failed for {url}: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn dial_hop(
    url: &str,
    pinned_ip: Option<IpAddr>,
    via_preview_proxy: bool,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    now_ns: i64,
) -> Result<FetchStream, WebviewError> {
    let scheme = scheme_of(url)?;
    let host = extract_url_host(url)?;
    if via_preview_proxy {
        let port = preview_leased_port(url, preview_proxy, now_ns)?;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let stream = connect_plain(addr, url).await?;
        return Ok(FetchStream::Plain(stream));
    }
    let ip = pinned_ip.ok_or_else(|| WebviewError::SsrfDenied {
        target: url.to_owned(),
        rule: "missing_pinned_dns_ips".to_owned(),
    })?;
    let port = extract_url_port(url)?;
    let addr = SocketAddr::new(ip, port);
    if scheme == "https" {
        let tls = build_rustls_client_config().map_err(|e| map_sandbox(e, url))?;
        let stream = connect_pinned_tls_to_addr(addr, &host, Arc::new(tls))
            .await
            .map_err(|e| map_sandbox(e, url))?;
        return Ok(FetchStream::Tls(Box::new(stream)));
    }
    let stream = connect_plain(addr, url).await?;
    Ok(FetchStream::Plain(stream))
}

fn build_get_request(
    url: &str,
    cookie_header: Option<&str>,
    user_agent: &str,
) -> Result<Vec<u8>, WebviewError> {
    let host = extract_url_host(url)?;
    let port = extract_url_port(url)?;
    let scheme = scheme_of(url)?;
    let path = url_path_and_query(url)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_header = if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    };
    if user_agent.is_empty()
        || user_agent.len() > 256
        || user_agent
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::InvalidUserAgent(
            "Html user agent must be 1..=256 bytes without control chars".to_owned(),
        ));
    }
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    if let Some(cookie) = cookie_header {
        if cookie.len() > 8 * 1024
            || cookie
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::HtmlRejected(
                "Html cookie header exceeds bounds or contains control chars".to_owned(),
            ));
        }
        req.push_str("Cookie: ");
        req.push_str(cookie);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    Ok(req.into_bytes())
}

async fn read_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    cap: usize,
) -> Result<String, WebviewError> {
    let mut buf = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        let n = reader
            .read(&mut byte)
            .await
            .map_err(|e| WebviewError::HtmlRejected(format!("HTTP read failed: {e}")))?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > cap {
            return Err(WebviewError::HtmlRejected(format!(
                "HTTP line exceeds {cap} bytes"
            )));
        }
        if buf.ends_with(b"\n") {
            break;
        }
    }
    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }
    String::from_utf8(buf)
        .map_err(|_| WebviewError::HtmlRejected("HTTP header is not UTF-8".to_owned()))
}

async fn read_exact_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
) -> Result<Vec<u8>, WebviewError> {
    if len > MAX_HTML_BYTES {
        return Err(WebviewError::HtmlRejected(format!(
            "HTML document size {len} exceeds {MAX_HTML_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| WebviewError::HtmlRejected(format!("HTTP body read failed: {e}")))?;
    Ok(body)
}

async fn read_chunked_body<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, WebviewError> {
    let mut body = Vec::new();
    loop {
        let line = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| WebviewError::HtmlRejected("HTTP chunk size is invalid".to_owned()))?;
        if size == 0 {
            let _ = read_line_bounded(reader, MAX_HTTP_LINE_BYTES).await?;
            break;
        }
        if body.len().saturating_add(size) > MAX_HTML_BYTES {
            return Err(WebviewError::HtmlRejected(format!(
                "HTML document size exceeds {MAX_HTML_BYTES}"
            )));
        }
        let chunk = read_exact_capped(reader, size).await?;
        body.extend_from_slice(&chunk);
        let crlf = read_line_bounded(reader, 2).await?;
        if !crlf.is_empty() {
            return Err(WebviewError::HtmlRejected(
                "HTTP chunk trailer is invalid".to_owned(),
            ));
        }
    }
    Ok(body)
}

async fn read_http_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
) -> Result<HttpResponse, WebviewError> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;
    let mut interim_responses = 0usize;
    let (status, headers) = loop {
        let status_line = timeout(
            HTML_IO_TIMEOUT,
            read_line_bounded(&mut reader, MAX_HTTP_LINE_BYTES),
        )
        .await
        .map_err(|_| WebviewError::HtmlRejected("HTTP status read timed out".to_owned()))??;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        let status_raw = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(WebviewError::HtmlRejected(
                "HTTP response version is not HTTP/1.x".to_owned(),
            ));
        }
        let status = status_raw
            .parse::<u16>()
            .map_err(|_| WebviewError::HtmlRejected("HTTP status code is invalid".to_owned()))?;
        let mut headers = Vec::new();
        header_bytes = header_bytes.saturating_add(status_line.len());
        loop {
            let line = timeout(
                HTML_IO_TIMEOUT,
                read_line_bounded(&mut reader, MAX_HTTP_LINE_BYTES),
            )
            .await
            .map_err(|_| WebviewError::HtmlRejected("HTTP header read timed out".to_owned()))??;
            header_bytes = header_bytes.saturating_add(line.len());
            if header_bytes > MAX_HTML_RESPONSE_HEADER_BYTES {
                return Err(WebviewError::HtmlRejected(format!(
                    "HTTP headers exceed {MAX_HTML_RESPONSE_HEADER_BYTES} bytes"
                )));
            }
            if line.is_empty() {
                break;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(WebviewError::HtmlRejected(
                    "HTTP folded headers are rejected".to_owned(),
                ));
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(WebviewError::HtmlRejected(
                    "HTTP header is missing a colon".to_owned(),
                ));
            };
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
        // RFC 9110 section 15.2: a client parses and skips 1xx interim responses, such as
        // `103 Early Hints`, before the final response. `101` ends HTTP/1.1 and stays final.
        if (100..200).contains(&status) && status != 101 {
            interim_responses = interim_responses.saturating_add(1);
            if interim_responses > MAX_HTTP_INTERIM_RESPONSES {
                return Err(WebviewError::HtmlRejected(format!(
                    "HTTP server sent more than {MAX_HTTP_INTERIM_RESPONSES} interim responses"
                )));
            }
            continue;
        }
        break (status, headers);
    };
    let body = if header_value(&headers, "transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        timeout(HTML_IO_TIMEOUT, read_chunked_body(&mut reader))
            .await
            .map_err(|_| WebviewError::HtmlRejected("HTTP body read timed out".to_owned()))??
    } else if let Some(raw_len) = header_value(&headers, "content-length") {
        let len = raw_len
            .parse::<usize>()
            .map_err(|_| WebviewError::HtmlRejected("HTTP content-length is invalid".to_owned()))?;
        timeout(HTML_IO_TIMEOUT, read_exact_capped(&mut reader, len))
            .await
            .map_err(|_| WebviewError::HtmlRejected("HTTP body read timed out".to_owned()))??
    } else {
        let mut body = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = timeout(HTML_IO_TIMEOUT, reader.read(&mut buf))
                .await
                .map_err(|_| WebviewError::HtmlRejected("HTTP body read timed out".to_owned()))?
                .map_err(|e| WebviewError::HtmlRejected(format!("HTTP body read failed: {e}")))?;
            if n == 0 {
                break;
            }
            if body.len().saturating_add(n) > MAX_HTML_BYTES {
                return Err(WebviewError::HtmlRejected(format!(
                    "HTML document size exceeds {MAX_HTML_BYTES}"
                )));
            }
            body.extend_from_slice(&buf[..n]);
        }
        body
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn fetch_html_document_async(
    req: &HtmlFetchRequest,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    router: &OriginTierRouter,
    now_ns: i64,
) -> Result<HtmlFetchOutcome, WebviewError> {
    if req.url.len() > MAX_URL_BYTES {
        return Err(WebviewError::SsrfDenied {
            target: req.url.chars().take(128).collect(),
            rule: format!("url_exceeded_max_{MAX_URL_BYTES}"),
        });
    }
    let mut current_url = req.url.clone();
    let mut current_ips = req.resolved_ips.clone();
    let mut redirects = 0usize;
    let mut cookie_header = req.cookie_header.clone();
    loop {
        require_html_origin(router, &current_url)?;
        let host = extract_url_host(&current_url)?;
        let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
        let is_preview = lower_host.ends_with(".localhost")
            || crate::preview::is_loopback_host_or_ip(&lower_host);
        let hop_ips = if is_preview {
            Vec::new()
        } else {
            pin_hop_ips(
                &current_url,
                &current_ips,
                req.egress_tier,
                req.allow_lan_rfc1918,
            )
            .await?
        };
        let preview_req = LinkPreviewRequest {
            url: current_url.clone(),
            resolved_ips: hop_ips.clone(),
            egress_tier: req.egress_tier,
            allow_lan_rfc1918: req.allow_lan_rfc1918,
            redirect_hops: Vec::new(),
        };
        let pinned = validate_link_preview_request(&preview_req, preview_proxy, now_ns)?;
        let mut stream = dial_hop(
            &current_url,
            pinned.pinned_ip,
            pinned.via_preview_proxy,
            preview_proxy,
            now_ns,
        )
        .await?;
        let raw_req = build_get_request(&current_url, cookie_header.as_deref(), &req.user_agent)?;
        timeout(HTML_IO_TIMEOUT, stream.write_all(&raw_req))
            .await
            .map_err(|_| WebviewError::HtmlRejected("HTTP request write timed out".to_owned()))?
            .map_err(|e| WebviewError::HtmlRejected(format!("HTTP request write failed: {e}")))?;
        let response = read_http_response(stream).await?;
        if is_redirect_status(response.status) {
            redirects = redirects.saturating_add(1);
            if redirects > usize::from(DEFAULT_MAX_REDIRECTS) {
                return Err(WebviewError::SsrfDenied {
                    target: current_url,
                    rule: format!("redirect_limit_exceeded_max_{DEFAULT_MAX_REDIRECTS}"),
                });
            }
            let location = header_value(&response.headers, "location").ok_or_else(|| {
                WebviewError::HtmlRejected("HTTP redirect is missing Location".to_owned())
            })?;
            let next_url = resolve_redirect_url(&current_url, location)?;
            let next_origin = extract_url_origin(&next_url)?;
            if next_origin != extract_url_origin(&current_url)? {
                cookie_header = None;
            }
            current_url = next_url;
            current_ips.clear();
            continue;
        }
        if !(200..300).contains(&response.status) {
            return Err(WebviewError::HtmlRejected(format!(
                "HTTP status {} is not a success",
                response.status
            )));
        }
        if let Some(encoding) = header_value(&response.headers, "content-encoding")
            && !encoding.eq_ignore_ascii_case("identity")
        {
            return Err(WebviewError::HtmlRejected(
                "HTTP content-encoding must be identity".to_owned(),
            ));
        }
        if let Some(content_type) = header_value(&response.headers, "content-type")
            && !is_html_content_type(content_type)
        {
            return Err(WebviewError::HtmlRejected(format!(
                "HTTP content-type {content_type} is not HTML"
            )));
        }
        if response.body.len() > MAX_HTML_BYTES {
            return Err(WebviewError::HtmlRejected(format!(
                "HTML document size {} exceeds {MAX_HTML_BYTES}",
                response.body.len()
            )));
        }
        return Ok(HtmlFetchOutcome {
            final_url: pinned.final_url,
            origin: pinned.origin,
            status: response.status,
            body: response.body,
            pinned_ip: pinned.pinned_ip,
            via_preview_proxy: pinned.via_preview_proxy,
            redirect_count: redirects,
        });
    }
}

/// Fetches one Html document through the single outbound SSRF path.
pub fn fetch_html_document(
    req: &HtmlFetchRequest,
    preview_proxy: Option<&LoopbackPreviewProxy>,
    router: &OriginTierRouter,
    now_ns: i64,
) -> Result<HtmlFetchOutcome, WebviewError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| WebviewError::HtmlRejected(format!("build fetch runtime failed: {e}")))?;
    rt.block_on(fetch_html_document_async(
        req,
        preview_proxy,
        router,
        now_ns,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_redirect_keeps_origin_for_relative_paths() {
        let next = resolve_redirect_url("https://docs.example.com/guide/intro", "/next")
            .unwrap_or_else(|e| panic!("abs: {e}"));
        assert_eq!(next, "https://docs.example.com/next");
        let rel = resolve_redirect_url("https://docs.example.com/guide/intro", "leaf")
            .unwrap_or_else(|e| panic!("rel: {e}"));
        assert_eq!(rel, "https://docs.example.com/guide/leaf");
    }

    #[test]
    fn resolve_redirect_rejects_control_chars() {
        assert!(resolve_redirect_url("https://docs.example.com/", "/x\u{202E}").is_err());
    }

    #[test]
    fn resolve_redirect_keeps_relative_references_with_a_url_in_the_query() {
        let base = "https://docs.example.com/guide/intro";
        for (location, want) in [
            (
                "/login?next=https://docs.example.com/guide/intro",
                "https://docs.example.com/login?next=https://docs.example.com/guide/intro",
            ),
            (
                "//docs.example.com/a?u=http://b.example.com/",
                "https://docs.example.com/a?u=http://b.example.com/",
            ),
            (
                "leaf?next=http://docs.example.com/",
                "https://docs.example.com/guide/leaf?next=http://docs.example.com/",
            ),
            ("HTTPS://docs.example.com/x", "HTTPS://docs.example.com/x"),
        ] {
            let got =
                resolve_redirect_url(base, location).unwrap_or_else(|e| panic!("{location}: {e}"));
            assert_eq!(got, want, "{location}");
        }
        for location in [
            "javascript://x",
            "ftp://docs.example.com/",
            "data:text/html,x",
        ] {
            assert!(
                resolve_redirect_url(base, location).is_err(),
                "{location} must stay rejected"
            );
        }
    }

    #[test]
    fn html_content_type_accepts_html_and_rejects_png() {
        assert!(is_html_content_type("text/html; charset=utf-8"));
        assert!(is_html_content_type("application/xhtml+xml"));
        assert!(!is_html_content_type("image/png"));
    }

    fn serve_html(body: &'static [u8], extra_headers: &'static str) -> u16 {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut stream, header.as_bytes());
                let _ = std::io::Write::write_all(&mut stream, body);
            }
        });
        port
    }

    fn preview_fixture(port: u16, now_ns: i64) -> (LoopbackPreviewProxy, String) {
        let proxy = LoopbackPreviewProxy::try_new().unwrap_or_else(|e| panic!("proxy: {e}"));
        let fwd = srx_sandbox::generate_forward_uuid().unwrap_or_else(|e| panic!("uuid: {e}"));
        let host = proxy.format_loopback_host("html", "wt-1", &fwd);
        proxy
            .register_route(
                &srx_sandbox::PreviewRoute {
                    branch_slug: "html".to_owned(),
                    worktree_id: "wt-1".to_owned(),
                    forward_uuid: fwd,
                    leased_port: port,
                    loopback_host: host.clone(),
                    expires_ns: now_ns + 60_000_000_000,
                },
                now_ns,
            )
            .unwrap_or_else(|e| panic!("route: {e}"));
        (proxy, host)
    }

    #[test]
    fn preview_fetch_loads_allowlisted_html() {
        let now_ns = 1_000_000_000i64;
        let port = serve_html(
            b"<html><head><title>Docs</title></head><body><p>Hello</p></body></html>",
            "",
        );
        let (proxy, host) = preview_fixture(port, now_ns);
        let origin = format!("http://{host}");
        let router = OriginTierRouter::with_html_allowlist(&[&origin], &[], vec![])
            .unwrap_or_else(|e| panic!("router: {e}"));
        let out = fetch_html_document(
            &HtmlFetchRequest {
                url: format!("{origin}/"),
                resolved_ips: Vec::new(),
                egress_tier: EgressTier::AirgapLocal,
                allow_lan_rfc1918: false,
                cookie_header: None,
                user_agent: "SharbhHtml/0.0.1".to_owned(),
            },
            Some(&proxy),
            &router,
            now_ns,
        )
        .unwrap_or_else(|e| panic!("fetch: {e}"));
        assert!(out.via_preview_proxy);
        assert_eq!(out.status, 200);
        assert!(
            std::str::from_utf8(&out.body)
                .unwrap_or("")
                .contains("Hello")
        );
    }

    #[test]
    fn preview_fetch_skips_interim_1xx_responses() {
        let now_ns = 1_000_000_000i64;
        let fetch = |reply: Vec<u8>| {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
            let port = listener
                .local_addr()
                .unwrap_or_else(|e| panic!("addr: {e}"))
                .port();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let _ = std::io::Write::write_all(&mut stream, &reply);
                }
            });
            let (proxy, host) = preview_fixture(port, now_ns);
            let origin = format!("http://{host}");
            let router = OriginTierRouter::with_html_allowlist(&[&origin], &[], vec![])
                .unwrap_or_else(|e| panic!("router: {e}"));
            fetch_html_document(
                &HtmlFetchRequest {
                    url: format!("{origin}/"),
                    resolved_ips: Vec::new(),
                    egress_tier: EgressTier::AirgapLocal,
                    allow_lan_rfc1918: false,
                    cookie_header: None,
                    user_agent: "SharbhHtml/0.0.1".to_owned(),
                },
                Some(&proxy),
                &router,
                now_ns,
            )
        };
        let final_response: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHello";

        let mut reply = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n".to_vec();
        reply.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        reply.extend_from_slice(final_response);
        let out = fetch(reply).unwrap_or_else(|e| panic!("fetch: {e}"));
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"Hello");

        let interim_run = |count: usize| {
            let mut reply = Vec::new();
            for _ in 0..count {
                reply.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
            }
            reply.extend_from_slice(final_response);
            reply
        };
        // Eight interim responses are within the cap of eight.
        let out = fetch(interim_run(8)).unwrap_or_else(|e| panic!("fetch after 8: {e}"));
        assert_eq!(out.status, 200);
        // Nine interim responses exceed the cap.
        match fetch(interim_run(9)) {
            Ok(out) => panic!("nine interim responses must fail, got {}", out.status),
            Err(e) => assert!(e.to_string().contains("interim responses"), "{e}"),
        }
    }

    #[test]
    fn preview_fetch_follows_relative_redirect_with_a_url_in_the_query() {
        let now_ns = 1_000_000_000i64;
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        std::thread::spawn(move || {
            let replies: [&[u8]; 2] = [
                b"HTTP/1.1 302 Found\r\nLocation: /login?next=https://docs.example.com/guide\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSigned",
            ];
            for reply in replies {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let _ = std::io::Write::write_all(&mut stream, reply);
                }
            }
        });
        let (proxy, host) = preview_fixture(port, now_ns);
        let origin = format!("http://{host}");
        let router = OriginTierRouter::with_html_allowlist(&[&origin], &[], vec![])
            .unwrap_or_else(|e| panic!("router: {e}"));
        let out = fetch_html_document(
            &HtmlFetchRequest {
                url: format!("{origin}/guide"),
                resolved_ips: Vec::new(),
                egress_tier: EgressTier::AirgapLocal,
                allow_lan_rfc1918: false,
                cookie_header: None,
                user_agent: "SharbhHtml/0.0.1".to_owned(),
            },
            Some(&proxy),
            &router,
            now_ns,
        )
        .unwrap_or_else(|e| panic!("fetch: {e}"));
        assert_eq!(out.status, 200);
        assert_eq!(out.redirect_count, 1);
        assert_eq!(
            out.final_url,
            format!("{origin}/login?next=https://docs.example.com/guide")
        );
        assert_eq!(out.body, b"Signed");
    }

    #[test]
    fn fetch_denies_loopback_and_unlisted_origins() {
        let now_ns = 1_000_000_000i64;
        let router =
            OriginTierRouter::with_html_allowlist(&["https://docs.example.com"], &[], vec![])
                .unwrap_or_else(|e| panic!("router: {e}"));
        let loopback = fetch_html_document(
            &HtmlFetchRequest {
                url: "http://127.0.0.1/".to_owned(),
                resolved_ips: vec!["127.0.0.1".parse().unwrap_or(IpAddr::from([127, 0, 0, 1]))],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                cookie_header: None,
                user_agent: "SharbhHtml/0.0.1".to_owned(),
            },
            None,
            &router,
            now_ns,
        );
        assert!(loopback.is_err());
        let unlisted = fetch_html_document(
            &HtmlFetchRequest {
                url: "https://evil.example.org/".to_owned(),
                resolved_ips: vec!["1.1.1.1".parse().unwrap_or(IpAddr::from([1, 1, 1, 1]))],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                cookie_header: None,
                user_agent: "SharbhHtml/0.0.1".to_owned(),
            },
            None,
            &router,
            now_ns,
        );
        assert!(matches!(unlisted, Err(WebviewError::HtmlRejected(_))));
        let metadata = fetch_html_document(
            &HtmlFetchRequest {
                url: "https://docs.example.com/".to_owned(),
                resolved_ips: vec![
                    "169.254.169.254"
                        .parse()
                        .unwrap_or(IpAddr::from([169, 254, 169, 254])),
                ],
                egress_tier: EgressTier::InternetRelay,
                allow_lan_rfc1918: false,
                cookie_header: None,
                user_agent: "SharbhHtml/0.0.1".to_owned(),
            },
            None,
            &router,
            now_ns,
        );
        assert!(matches!(metadata, Err(WebviewError::SsrfDenied { .. })));
    }

    #[test]
    fn engine_html_session_extracts_preview_page() {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let now_ns = i64::try_from(now_ns).unwrap_or(i64::MAX);
        let port = serve_html(
            b"<html><head><title>Docs</title></head><body><h1>Hello</h1></body></html>",
            "",
        );
        let (proxy, host) = preview_fixture(port, now_ns);
        let origin = format!("http://{host}");
        let engine = crate::profile::IsolatedWebviewEngine::new(
            Some(std::sync::Arc::new(proxy)),
            EgressTier::AirgapLocal,
            false,
        )
        .with_html_allowlist(&[&origin])
        .unwrap_or_else(|e| panic!("allowlist: {e}"));
        let opened = engine
            .html_session_open("docs", &format!("{origin}/"), &[], 320, 240, None)
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert_eq!(opened.title, "Docs");
        assert!(opened.extract.contains("Hello"));
        assert_eq!(opened.trust_rank, srx_proto::TrustRank::UntrustedExternal);
        let png = engine
            .html_session_screenshot("docs")
            .unwrap_or_else(|e| panic!("shot: {e}"));
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G']));
        assert!(engine.html_session_close("docs").unwrap_or(false));
    }
}
