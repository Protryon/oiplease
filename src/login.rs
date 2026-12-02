use axol::{Error, Result};
use axol_http::Uri;
use url::Url;

use crate::{config::REDIRECT_URL, oidc::OIDC};

/// The target URL from the `url` query parameter.
///
/// ingress-nginx sends it escaped after the host (`url=https://host%2Fa%3Fb%3D1`).
/// F5 NGINX Ingress Controller appends `$request_uri` raw (`url=https://host/a?b=1&c=2`),
/// so everything after `url=` is the URL, including any `&`. Try the raw form first: in
/// the escaped form the `%2F` lands in the host, which never parses, so it falls through
/// to normal query decoding.
fn target_url(raw: &str) -> Option<Url> {
    if let Some(rest) = raw.strip_prefix("url=") {
        if rest.starts_with("https://") || rest.starts_with("http://") {
            if let Ok(url) = Url::parse(rest) {
                return Some(url);
            }
        }
    }
    url::form_urlencoded::parse(raw.as_bytes())
        .find(|(k, _)| k == "url")
        .and_then(|(_, v)| Url::parse(&v).ok())
}

pub async fn login(uri: Uri) -> Result<Url> {
    let target = target_url(uri.query().unwrap_or_default()).ok_or_else(|| Error::bad_request("missing or invalid url"))?;
    let mut redirect_uri = REDIRECT_URL.clone();
    redirect_uri
        .query_pairs_mut()
        .append_pair("url", target.as_str());
    Ok(OIDC.auth_url(redirect_uri).await)
}

#[cfg(test)]
mod tests {
    use super::target_url;

    #[test]
    fn encoded_ingress_nginx() {
        let u = target_url("url=https%3A%2F%2Fbase.rq.fo%2Fa%3Fb%3D1%26c%3D2").unwrap();
        assert_eq!(u.as_str(), "https://base.rq.fo/a?b=1&c=2");
    }

    #[test]
    fn escaped_after_host_ingress_nginx() {
        // the exact form ingress-nginx's auth-signin produces
        assert_eq!(target_url("url=https://base.rq.fo%2F").unwrap().as_str(), "https://base.rq.fo/");
        assert_eq!(target_url("url=https://rq.fo%2Fradarr").unwrap().as_str(), "https://rq.fo/radarr");
        assert_eq!(
            target_url("url=https://rq.fo%2Fjs%2Fsettings%3Fa%3D1%26b%3D2").unwrap().as_str(),
            "https://rq.fo/js/settings?a=1&b=2"
        );
    }

    #[test]
    fn raw_nginx_ic() {
        let u = target_url("url=https://base.rq.fo/a?b=1&c=2%20x").unwrap();
        assert_eq!(u.as_str(), "https://base.rq.fo/a?b=1&c=2%20x");
    }

    #[test]
    fn missing_or_bad() {
        assert!(target_url("x=1").is_none());
        assert!(target_url("url=not-a-url").is_none());
    }
}
