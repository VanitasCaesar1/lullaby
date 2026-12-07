//! A request body ceiling and a request timeout for every route (ASVS 15.2.2).
//!
//! One middleware, outside every route and every other middleware that reads the body or the
//! database, does both:
//!
//! - **Body ceiling.** An ordinary route takes `server.max_body_bytes` (64 KiB by default). The
//!   few routes whose payloads are legitimately larger keep a ceiling sized from the limits of
//!   their own payload ([`RequestLimits::body_limit`]); a configured default above that ceiling
//!   wins. A `Content-Length` over the ceiling is refused before any byte is read; a body with no
//!   length (chunked) is read up to the ceiling and refused when it goes over. The body is read
//!   here, in full, before the handler runs, so a handler never sees an oversized body and a
//!   handler that turns its own extractor error into `400` cannot hide the `413`. The answer is
//!   `413` with the one error body (`payload_too_large`).
//! - **Timeout.** The whole of that read, the middleware below and the handler must produce the
//!   response head within `server.request_timeout_secs` (30 by default), or the answer is `408`
//!   with the one error body (`request_timeout`). The clock stops when the head is ready: a
//!   streamed response body (the user export) is not cut, the same as `tower_http`'s
//!   `TimeoutLayer`, which only races the response future. A slow upload is inside the clock.
//!
//! What this cannot do: `axum::serve` (axum 0.7) offers no header-read timeout, so a client that
//! trickles its request line and headers is held until the connection closes. The reverse proxy
//! must set that timeout (`site/content/docs/operations/rate-limiting.mdx`).

use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use lullaby_common::config::ServerConfig;

use crate::error::ApiError;
use crate::error_code::ErrorCode;

const KIB: usize = 1024;

/// A form-encoded SAML response is base64 (at most [`lullaby_core::saml::MAX_RESPONSE_B64_BYTES`])
/// with `+`, `/` and `=` percent-encoded, which is three bytes each at the worst, plus the
/// other fields.
const SAML_ACS_BYTES: usize = 3 * lullaby_core::saml::MAX_RESPONSE_B64_BYTES + 8 * KIB;
/// Configuring SAML posts the IdP's metadata (at most
/// [`lullaby_core::saml::MAX_METADATA_BYTES`]) as a JSON string, whose quotes are escaped.
const SAML_CONFIG_BYTES: usize = 2 * lullaby_core::saml::MAX_METADATA_BYTES + 16 * KIB;
/// A brand upload is the file itself: the largest kind is a font.
const BRAND_ASSET_BYTES: usize = crate::brand_assets::MAX_FONT_BYTES;
/// A brand look and its texts: 20 languages of every text at its character limit
/// (`branding_texts_fit_their_ceiling` proves it) and 32 KiB of CSS.
const BRANDING_BYTES: usize = 1024 * KIB;
/// SCIM resources are capped at 256 KiB each (`scim::groups::MAX_DOC_BYTES`), with room for the
/// request's own framing.
const SCIM_BYTES: usize = 2 * crate::scim::groups::MAX_DOC_BYTES;
/// The service API's bulk calls: 500 items at a few hundred bytes each.
const INTERNAL_BYTES: usize = 256 * KIB;

/// The limits in force, built once at boot from `[server]`.
#[derive(Debug, Clone)]
pub struct RequestLimits {
    timeout: Duration,
    default_body: usize,
}

impl RequestLimits {
    pub fn from_config(server: &ServerConfig) -> Self {
        Self {
            timeout: Duration::from_secs(server.request_timeout_secs),
            default_body: server.max_body_bytes,
        }
    }

    /// The largest body, in bytes, a request to `path` may carry.
    pub fn body_limit(&self, path: &str) -> usize {
        self.default_body.max(route_ceiling(path))
    }
}

/// The larger ceiling of the few routes that need one, or `0` for an ordinary route.
fn route_ceiling(path: &str) -> usize {
    if path == "/admin/branding/assets" {
        BRAND_ASSET_BYTES
    } else if matches(path, "/sso/saml/:org_slug/acs") {
        SAML_ACS_BYTES
    } else if is_saml_config(path) {
        SAML_CONFIG_BYTES
    } else if is_branding_write(path) {
        BRANDING_BYTES
    } else if path.starts_with("/scim/v2/") {
        SCIM_BYTES
    } else if path.starts_with("/internal/") {
        INTERNAL_BYTES
    } else {
        0
    }
}

/// The path's segments, with each `:param` position matched by any one non-empty segment.
fn matches(path: &str, pattern: &str) -> bool {
    let mut got = path.trim_end_matches('/').split('/');
    let mut want = pattern.split('/');
    loop {
        match (got.next(), want.next()) {
            (None, None) => return true,
            (Some(g), Some(w)) if w.starts_with(':') && !g.is_empty() => {}
            (Some(g), Some(w)) if g == w => {}
            _ => return false,
        }
    }
}

/// The SAML configuration routes (metadata up to 1 MiB in JSON). Exact shapes, so a made-up path
/// that merely contains `/sso/saml` gets the default ceiling.
fn is_saml_config(path: &str) -> bool {
    [
        "/setup/sso/saml",
        "/setup/sso/saml/prepare",
        "/setup/sso/saml/refresh-metadata",
        "/organizations/:org_id/sso/saml",
        "/organizations/:org_id/sso/saml/prepare",
        "/organizations/:org_id/sso/saml/refresh-metadata",
    ]
    .iter()
    .any(|pattern| matches(path, pattern))
}

/// The branding routes that take a brand (texts in every language and custom CSS). Exact shapes,
/// as for SAML.
fn is_branding_write(path: &str) -> bool {
    [
        "/admin/branding",
        "/admin/branding/preview",
        "/admin/clients/:client_id/branding",
        "/admin/clients/:client_id/branding/preview",
        "/admin/organizations/:org_id/branding",
        "/clients/:client_id/branding",
        "/organizations/:org_id/branding",
    ]
    .iter()
    .any(|pattern| matches(path, pattern))
}

fn too_large(limit: usize) -> Response {
    ApiError::from_code(
        ErrorCode::PayloadTooLarge,
        format!("The request body is over the {limit}-byte limit for this route"),
    )
    .into_response()
}

fn timed_out() -> Response {
    ApiError::from_code(
        ErrorCode::RequestTimeout,
        "The request took too long to complete",
    )
    .into_response()
}

/// Read the whole body, up to `limit` bytes. `Err` is the response to send.
async fn read_body(body: Body, limit: usize) -> Result<Bytes, Response> {
    let mut stream = body.into_data_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return Err(ApiError::from_code(
                ErrorCode::InvalidBody,
                "The request body could not be read",
            )
            .into_response());
        };
        if buf.len() + chunk.len() > limit {
            return Err(too_large(limit));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

/// See the module docs.
pub async fn request_limits(
    State(limits): State<Arc<RequestLimits>>,
    request: Request,
    next: Next,
) -> Response {
    let limit = limits.body_limit(request.uri().path());
    let work = async move {
        let (mut parts, body) = request.into_parts();
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<usize>().ok());
        if declared.is_some_and(|n| n > limit) {
            return too_large(limit);
        }
        let body = if axum::body::HttpBody::size_hint(&body).exact() == Some(0) {
            body
        } else {
            match read_body(body, limit).await {
                Ok(bytes) => Body::from(bytes),
                Err(response) => return response,
            }
        };
        // The body is already within `limit`; axum's own 2 MiB extractor default must not undercut a
        // route whose ceiling is higher.
        parts.extensions.insert(DefaultBodyLimit::max(limit));
        next.run(Request::from_parts(parts, body)).await
    };
    match tokio::time::timeout(limits.timeout, work).await {
        Ok(response) => response,
        Err(_) => timed_out(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::config::DEFAULT_MAX_BODY_BYTES;

    fn limits(default_body: usize) -> RequestLimits {
        RequestLimits {
            timeout: Duration::from_secs(30),
            default_body,
        }
    }

    #[test]
    fn an_ordinary_route_gets_the_default_and_a_listed_route_its_own_ceiling() {
        let l = limits(DEFAULT_MAX_BODY_BYTES);
        for path in [
            "/login",
            "/token",
            "/admin/users",
            "/sso/saml/acme/slo",
            "/health",
        ] {
            assert_eq!(l.body_limit(path), 64 * KIB, "{path}");
        }
        assert_eq!(l.body_limit("/admin/branding/assets"), 1024 * KIB);
        assert_eq!(l.body_limit("/sso/saml/acme/acs"), SAML_ACS_BYTES);
        for path in [
            "/setup/sso/saml",
            "/setup/sso/saml/prepare",
            "/organizations/7/sso/saml",
            "/organizations/7/sso/saml/refresh-metadata",
        ] {
            assert_eq!(l.body_limit(path), SAML_CONFIG_BYTES, "{path}");
        }
        for path in [
            "/admin/branding",
            "/admin/clients/a/branding",
            "/organizations/7/branding",
        ] {
            assert_eq!(l.body_limit(path), BRANDING_BYTES, "{path}");
        }
        assert_eq!(l.body_limit("/scim/v2/d/Groups/1"), SCIM_BYTES);
        assert_eq!(
            l.body_limit("/internal/users/global-roles/bulk"),
            INTERNAL_BYTES
        );
    }

    #[test]
    fn a_made_up_path_that_only_contains_a_listed_word_gets_the_default() {
        let l = limits(DEFAULT_MAX_BODY_BYTES);
        for path in [
            "/nope/branding",
            "/branding",
            "/branding/custom.css",
            "/admin/branding/elsewhere",
            "/x/organizations/7/branding",
            "/organizations//branding",
            "/nope/sso/saml",
            "/organizations/7/sso/saml/other",
            "/sso/saml/a/b/acs",
            "/sso/saml//acs",
        ] {
            assert_eq!(l.body_limit(path), 64 * KIB, "{path}");
        }
        assert_eq!(l.body_limit("/admin/branding/"), BRANDING_BYTES);
    }

    #[test]
    fn a_configured_default_above_a_ceiling_wins_and_below_it_does_not_lower_it() {
        assert_eq!(
            limits(8 * 1024 * KIB).body_limit("/scim/v2/d/Users"),
            8 * 1024 * KIB
        );
        assert_eq!(limits(1024).body_limit("/scim/v2/d/Users"), SCIM_BYTES);
        assert_eq!(limits(1024).body_limit("/login"), 1024);
    }

    #[test]
    fn the_ceilings_cover_the_largest_legitimate_payloads() {
        // Percent-encoding every base64 character that needs it, at the response limit.
        let worst = "SAMLResponse=".len()
            + lullaby_core::saml::MAX_RESPONSE_B64_BYTES * 3
            + "&RelayState=".len()
            + 80;
        assert!(worst <= SAML_ACS_BYTES);
        // The largest allowed metadata, every byte a quote.
        assert!(
            2 * lullaby_core::saml::MAX_METADATA_BYTES + "{\"metadata_xml\":\"\"}".len()
                <= SAML_CONFIG_BYTES
        );
        const {
            assert!(crate::brand_assets::MAX_IMAGE_BYTES <= BRAND_ASSET_BYTES);
            assert!(crate::brand_assets::MAX_FONT_BYTES <= BRAND_ASSET_BYTES);
        }
    }

    #[test]
    fn branding_texts_fit_their_ceiling() {
        use lullaby_common::branding::{css::MAX_CSS_BYTES, texts};
        let keys = texts::text_keys();
        // Every locale, every text key at its character limit, in JSON.
        let per_locale: usize = keys
            .iter()
            .map(|k| k.key.len() + texts::MAX_TEXT_CHARS + 6)
            .sum();
        let worst = texts::MAX_LOCALES * (per_locale + 16) + MAX_CSS_BYTES;
        assert!(
            worst <= BRANDING_BYTES,
            "{worst} bytes of branding do not fit {BRANDING_BYTES}"
        );
    }
}
