//! Minimaler HTTP/1.1-Client über einen bereits gebundenen TLS-Stream.
//!
//! Die Kanalbindung (`swarmblock_core::pull_transport::connect_pull`) läuft vor
//! dem HTTP-Start; hier wird genau eine Anfrage auf dieser Verbindung gestellt
//! und die Antwort mit hartem Größenlimit gelesen. Keine Weiterleitungen, keine
//! Proxys.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{AgentError, Result};

fn net_err(what: &str, e: impl std::fmt::Display) -> AgentError {
    AgentError::Network(format!("{what}: {e}"))
}

/// Stellt eine Anfrage und liefert Status und Körper. Der Körper wird
/// gestreamt gelesen; mehr als `max` Bytes sind ein Fehler.
pub async fn exchange<S>(
    stream: S,
    host_header: &str,
    method: &str,
    path_and_query: &str,
    body: Option<Vec<u8>>,
    max: usize,
    timeout: Duration,
) -> Result<(StatusCode, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let fut = async {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
                .await
                .map_err(|e| net_err("http handshake failed", e))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let has_body = body.is_some();
        let mut rb = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::CONNECTION, "close");
        if has_body {
            rb = rb.header(hyper::header::CONTENT_TYPE, "application/x-protobuf");
        }
        let req = rb
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| net_err("invalid request", e))?;
        let result = async {
            let mut resp = sender
                .send_request(req)
                .await
                .map_err(|e| net_err("request failed", e))?;
            let status = resp.status();
            if resp
                .headers()
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|l| l > max as u64)
            {
                return Err(AgentError::Network(format!(
                    "{path_and_query}: response larger than {max} bytes"
                )));
            }
            let mut out = Vec::new();
            while let Some(frame) = resp.body_mut().frame().await {
                let frame = frame.map_err(|e| net_err("reading the response failed", e))?;
                if let Some(data) = frame.data_ref() {
                    if out.len() + data.len() > max {
                        return Err(AgentError::Network(format!(
                            "{path_and_query}: response larger than {max} bytes"
                        )));
                    }
                    out.extend_from_slice(data);
                }
            }
            Ok((status, out))
        }
        .await;
        driver.abort();
        result
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| AgentError::Network(format!("{path_and_query}: request timed out")))?
}
