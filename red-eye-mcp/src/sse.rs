use axum::http::HeaderValue;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use tokio_util::sync::CancellationToken;

// GET /mcp: a legal header-only answer for stream requests; the real
// messages stay on POST. The stream stays open until shutdown.
pub fn open(shutdown: CancellationToken) -> Response {
    let stream = futures_util::stream::once(async move {
        shutdown.cancelled().await;
        Ok::<_, std::convert::Infallible>(Event::default().comment("closing"))
    });
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn open_answers_an_event_stream() {
        let resp = open(tokio_util::sync::CancellationToken::new());
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(ct.starts_with("text/event-stream"), "content-type: {}", ct);
        assert_eq!(
            resp.headers()
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok()),
            Some("no")
        );
    }
}
