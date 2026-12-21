//! Serving of the web panel (`admin_panel_dir`) by the admin listener.
//!
//! Only `GET`/`HEAD`; paths under `/api/` belong to the API. If a file does not
//! exist and the path has no file extension, `index.html` is served
//! (SPA fallback). Path traversal is excluded: only normal path components are
//! accepted (no percent-decoding), and the resolved path must lie under the
//! canonical panel directory (symlinks pointing outside are not served).

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

use super::auth::ApiState;
use super::error::ApiError;

/// Largest file to serve.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("strict-transport-security", "max-age=31536000"),
    ("cross-origin-opener-policy", "same-origin"),
];

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    for (k, v) in SECURITY_HEADERS {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    resp
}

fn file_response(method: &Method, path: &Path, data: Vec<u8>, cache: &'static str) -> Response {
    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(data)
    };
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type(path)));
    h.insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    with_security_headers(resp)
}

/// Relative path from the URI; `None` for anything except normal components.
fn relative_path(uri_path: &str) -> Option<PathBuf> {
    if uri_path.contains(['\\', '\0', '%']) {
        return None;
    }
    let mut out = PathBuf::new();
    for c in Path::new(uri_path.trim_start_matches('/')).components() {
        match c {
            // Dotfiles/-directories (`.git`, `.env`, ...) are never served.
            Component::Normal(n) if n.as_encoded_bytes().starts_with(b".") => return None,
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Reads `rel` below `root` (canonical); `None` if it is not a regular file
/// within `root`.
async fn read_inside(root: &Path, rel: &Path) -> Option<(PathBuf, Vec<u8>)> {
    let full = tokio::fs::canonicalize(root.join(rel)).await.ok()?;
    if !full.starts_with(root) {
        return None;
    }
    let meta = tokio::fs::metadata(&full).await.ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let data = tokio::fs::read(&full).await.ok()?;
    Some((full, data))
}

/// Fallback of the router: panel files, otherwise 404 from the API.
pub async fn serve(State(st): State<Arc<ApiState>>, method: Method, uri: Uri) -> Response {
    let Some(root) = st.panel_dir.as_deref() else {
        return ApiError::not_found().into_response();
    };
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") || !matches!(method, Method::GET | Method::HEAD)
    {
        return ApiError::not_found().into_response();
    }
    let Some(rel) = relative_path(path) else {
        return with_security_headers(StatusCode::NOT_FOUND.into_response());
    };
    if !rel.as_os_str().is_empty() {
        if let Some((full, data)) = read_inside(root, &rel).await {
            let cache = if rel.starts_with("assets") {
                "public, max-age=31536000, immutable"
            } else {
                "no-store"
            };
            return file_response(&method, &full, data, cache);
        }
        // Missing file with an extension: no SPA fallback.
        if rel.extension().is_some() {
            return with_security_headers(StatusCode::NOT_FOUND.into_response());
        }
    }
    match read_inside(root, Path::new("index.html")).await {
        Some((full, data)) => file_response(&method, &full, data, "no-store"),
        None => with_security_headers(StatusCode::NOT_FOUND.into_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths() {
        assert_eq!(relative_path("/").unwrap(), PathBuf::new());
        assert_eq!(
            relative_path("/assets/a-1.js").unwrap(),
            PathBuf::from("assets/a-1.js")
        );
        for bad in [
            "/../etc/passwd",
            "/a/../../b",
            "/a%2e%2e/b",
            "/a\\..\\b",
            "//etc/passwd/..",
            "/.env",
            "/.git/config",
            "/assets/.hidden",
            "/.well-known/x",
        ] {
            assert!(relative_path(bad).is_none(), "{bad}");
        }
        assert!(relative_path("/assets/a.b.js").is_some());
    }
}
