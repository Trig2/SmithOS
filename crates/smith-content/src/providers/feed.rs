//! RSS, Atom, and JSON Feed ingestion backed by feed-rs.

use crate::{
    config::NetworkSettings,
    domain::{
        CategoryOrigin, ContentAuthor, ContentCategory, ContentItem, ContentSource, ContentType,
        SourceStatus,
    },
    errors::{ContentError, ContentResult},
    ports::ContentSourceProvider,
};
use feed_rs::{model::Entry, parser};
use reqwest::{Client, Url, header::LOCATION};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

const MAX_REDIRECTS: usize = 5;

/// Fetches and normalizes RSS, Atom, and JSON Feed sources.
///
/// Redirects are handled manually so every destination is revalidated and DNS-pinned.
pub struct FeedSourceProvider {
    network: NetworkSettings,
}

impl FeedSourceProvider {
    /// Build a provider using the subsystem's network policy.
    pub fn new(network: NetworkSettings) -> ContentResult<Self> {
        if network.request_timeout_secs == 0 || network.max_response_bytes == 0 {
            return Err(ContentError::Configuration(
                "feed provider requires non-zero timeout and response-size limits".into(),
            ));
        }

        // A fresh client is created for each validated destination. Domain names are
        // resolved first and pinned to the validated addresses for that request.
        Ok(Self { network })
    }

    /// Parse already-downloaded feed bytes. Exposed for deterministic ingestion tests
    /// and for callers that obtain feed bytes through a separately managed transport.
    pub fn parse_bytes(
        &self,
        source: &ContentSource,
        bytes: &[u8],
        limit: usize,
    ) -> ContentResult<Vec<ContentItem>> {
        validate_source(source)?;

        if bytes.len() > self.network.max_response_bytes {
            return Err(provider_error("feed response exceeds configured size limit"));
        }

        let feed = parser::Builder::new()
            .sanitize_content(true)
            .build()
            .parse(bytes)
            .map_err(|error| provider_error(format!("feed parsing failed: {error}")))?;

        let mut items = Vec::with_capacity(feed.entries.len().min(limit));
        for entry in feed.entries.iter().take(limit) {
            if let Some(item) = normalize_entry(source, entry)? {
                items.push(item);
            }
        }

        Ok(items)
    }

    async fn download(&self, initial_url: &Url) -> ContentResult<Vec<u8>> {
        let mut url = initial_url.clone();

        for redirect_count in 0..=MAX_REDIRECTS {
            let (host, addresses) = resolve_public_destination(&url).await?;
            let client = build_http_client(self.network.request_timeout_secs, Some((&host, &addresses)))?;
            let response = client
                .get(url.clone())
                .header(
                    reqwest::header::ACCEPT,
                    "application/atom+xml, application/rss+xml, application/feed+json, application/xml, text/xml, application/json;q=0.9, */*;q=0.1",
                )
                .send()
                .await
                .map_err(|error| provider_error(format!("feed request failed: {error}")))?;

            if response.status().is_redirection() {
                if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                    return Err(provider_error(format!(
                        "feed server returned unsupported redirect status {}",
                        response.status()
                    )));
                }
                if redirect_count == MAX_REDIRECTS {
                    return Err(provider_error("feed exceeded the maximum redirect count"));
                }

                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| provider_error("feed redirect did not contain a valid Location header"))?;
                let next_url = validate_redirect_url(&url, location)?;

                // The next loop iteration resolves and validates the redirect target
                // independently before opening a connection to it.
                url = next_url;
                continue;
            }

            if !response.status().is_success() {
                return Err(provider_error(format!(
                    "feed server returned HTTP status {}",
                    response.status()
                )));
            }

            if let Some(length) = response.content_length()
                && length > self.network.max_response_bytes as u64
            {
                return Err(provider_error("feed response exceeds configured size limit"));
            }

            let mut response = response;
            let mut body = Vec::new();

            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| provider_error(format!("could not read feed response: {error}")))?
            {
                if body.len().saturating_add(chunk.len()) > self.network.max_response_bytes {
                    return Err(provider_error("feed response exceeds configured size limit"));
                }
                body.extend_from_slice(&chunk);
            }

            return Ok(body);
        }

        Err(provider_error("feed redirect processing terminated unexpectedly"))
    }
}

#[async_trait::async_trait]
impl ContentSourceProvider for FeedSourceProvider {
    fn provider_id(&self) -> &'static str {
        "feed"
    }

    async fn fetch(&self, source: &ContentSource, limit: usize) -> ContentResult<Vec<ContentItem>> {
        if !self.network.enabled {
            return Err(provider_error("network access is disabled by configuration"));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }

        validate_source(source)?;

        if source.status != SourceStatus::Active {
            return Err(ContentError::InvalidSource(
                "content source is not active".into(),
            ));
        }

        let raw_url = source.feed_url.as_deref().unwrap_or(&source.base_url);
        let url = validate_http_url(raw_url)?;
        let bytes = self.download(&url).await?;
        self.parse_bytes(source, &bytes, limit)
    }
}

fn validate_source(source: &ContentSource) -> ContentResult<()> {
    source
        .validate()
        .map_err(|error| ContentError::InvalidSource(error.into()))?;

    let provider = source.provider.to_ascii_lowercase();
    if !matches!(provider.as_str(), "feed" | "rss" | "atom" | "json_feed") {
        return Err(ContentError::InvalidSource(format!(
            "unsupported feed provider identifier: {}",
            source.provider
        )));
    }

    Ok(())
}

fn validate_http_url(raw_url: &str) -> ContentResult<Url> {
    let url = Url::parse(raw_url)
        .map_err(|error| ContentError::InvalidSource(format!("invalid feed URL: {error}")))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(ContentError::InvalidSource(
            "feed URL must use HTTP or HTTPS".into(),
        ));
    }
    if url.host_str().is_none() {
        return Err(ContentError::InvalidSource(
            "feed URL must contain a host".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ContentError::InvalidSource(
            "feed URL must not contain embedded credentials".into(),
        ));
    }
    if let Some(host) = url.host_str()
        && let Some(address) = parse_ip_address(host)
        && !is_public_address(address)
    {
        return Err(ContentError::InvalidSource(
            "feed URL must not target a non-public IP address".into(),
        ));
    }

    Ok(url)
}

fn parse_ip_address(host: &str) -> Option<IpAddr> {
    host.strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

/// Rejects special-use, private, local, documentation, and non-global addresses.
/// IPv6 is restricted to global-unicast space; IPv4-mapped IPv6 is checked as IPv4.
fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            let segments = ip.segments();
            let global_unicast = segments[0] & 0xe000 == 0x2000; // 2000::/3
            let protocol_assignment = segments[0] == 0x2001 && segments[1] <= 0x01ff;
            let documentation =
                (segments[0] == 0x2001 && segments[1] == 0x0db8)
                    || (segments[0] == 0x3fff && segments[1] <= 0x0fff);
            let deprecated_6to4 = segments[0] == 0x2002;
            global_unicast
                && !protocol_assignment
                && !documentation
                && !deprecated_6to4
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
        }
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let first = octets[0];
    let second = octets[1];
    let third = octets[2];

    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || first == 0
        || (first == 100 && (64..=127).contains(&second)) // shared address space
        || (first == 192 && second == 0 && third == 0) // protocol assignments
        || (first == 192 && second == 0 && third == 2) // documentation
        || (first == 192 && second == 88 && third == 99) // deprecated 6to4 relay
        || (first == 198 && (second == 18 || second == 19)) // benchmarking
        || (first == 198 && second == 51 && third == 100) // documentation
        || (first == 203 && second == 0 && third == 113) // documentation
        || first >= 240)
}

fn validate_redirect_url(current: &Url, location: &str) -> ContentResult<Url> {
    let joined = current
        .join(location)
        .map_err(|error| provider_error(format!("invalid feed redirect URL: {error}")))?;
    let next = validate_http_url(joined.as_str())
        .map_err(|error| provider_error(format!("unsafe feed redirect destination: {error}")))?;

    if current.scheme() == "https" && next.scheme() != "https" {
        return Err(provider_error("HTTPS feed redirects may not downgrade to HTTP"));
    }

    Ok(next)
}

async fn resolve_public_destination(url: &Url) -> ContentResult<(String, Vec<SocketAddr>)> {
    let host = url
        .host_str()
        .ok_or_else(|| provider_error("feed URL has no host"))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| provider_error("feed URL has no known port"))?;

    if let Some(address) = parse_ip_address(&host) {
        if !is_public_address(address) {
            return Err(provider_error("feed destination resolved to a non-public IP address"));
        }
        return Ok((host, vec![SocketAddr::new(address, port)]));
    }

    let resolved = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|error| provider_error(format!("could not resolve feed host: {error}")))?;
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();

    for address in resolved {
        if !is_public_address(address.ip()) {
            return Err(provider_error(
                "feed host resolves to a non-public IP address; request blocked",
            ));
        }
        if seen.insert(address.ip()) {
            addresses.push(SocketAddr::new(address.ip(), port));
        }
    }

    if addresses.is_empty() {
        return Err(provider_error("feed host did not resolve to any addresses"));
    }

    Ok((host, addresses))
}

fn build_http_client(
    timeout_secs: u64,
    pinned_host: Option<(&str, &[SocketAddr])>,
) -> ContentResult<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent("SmithOS Content Intelligence/0.1");

    if let Some((host, addresses)) = pinned_host {
        builder = builder.resolve_to_addrs(host, addresses);
    }

    builder
        .build()
        .map_err(|error| provider_error(format!("could not build HTTP client: {error}")))
}

fn normalize_entry(source: &ContentSource, entry: &Entry) -> ContentResult<Option<ContentItem>> {
    let Some(title) = entry
        .title
        .as_ref()
        .map(|text| text.content.trim())
        .filter(|title| !title.is_empty())
    else {
        return Ok(None);
    };

    let link = entry
        .links
        .iter()
        .find(|link| matches!(link.rel.as_deref(), None | Some("alternate")))
        .or_else(|| entry.links.first())
        .map(|link| link.href.as_str());

    let Some(link) = link else {
        return Ok(None);
    };

    let canonical_url = resolve_entry_url(source, entry, link)?;
    let mut item = ContentItem::from_source(
        source,
        canonical_url,
        title.to_owned(),
        ContentType::Article,
    );

    item.external_id = Some(entry.id.clone()).filter(|id| !id.trim().is_empty());
    item.description = entry
        .summary
        .as_ref()
        .map(|summary| summary.content.trim().to_owned())
        .filter(|summary| !summary.is_empty());
    item.body = entry
        .content
        .as_ref()
        .and_then(|content| content.body.clone())
        .filter(|body| !body.trim().is_empty());
    item.authors = entry
        .authors
        .iter()
        .filter_map(|person| {
            let name = person.name.trim();
            if name.is_empty() {
                return None;
            }

            let mut author = ContentAuthor::new(name);
            author.profile_url = person.uri.clone();
            Some(author)
        })
        .collect();
    item.categories = entry
        .categories
        .iter()
        .map(|category| category.term.trim())
        .filter(|term| !term.is_empty())
        .map(|term| ContentCategory::new(term, CategoryOrigin::Provider))
        .collect();
    item.language = entry.language.clone();
    item.published_at = entry.published;
    item.updated_at = entry.updated.unwrap_or(item.discovered_at);

    item.validate()
        .map_err(|error| ContentError::InvalidContent(error.into()))?;

    Ok(Some(item))
}

fn resolve_entry_url(source: &ContentSource, entry: &Entry, link: &str) -> ContentResult<String> {
    let base = entry
        .base
        .as_deref()
        .or(source.feed_url.as_deref())
        .unwrap_or(&source.base_url);

    let base_url = validate_http_url(base)?;
    let resolved = base_url
        .join(link)
        .map_err(|error| ContentError::InvalidContent(format!("invalid entry URL: {error}")))?;

    if !matches!(resolved.scheme(), "http" | "https") || resolved.host_str().is_none() {
        return Err(ContentError::InvalidContent(
            "entry URL must resolve to HTTP or HTTPS".into(),
        ));
    }

    Ok(resolved.to_string())
}

fn provider_error(message: impl Into<String>) -> ContentError {
    ContentError::Provider {
        provider: "feed".into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> ContentSource {
        ContentSource::new(
            "Example feed",
            "https://example.com/",
            "rss",
        )
    }

    fn provider() -> FeedSourceProvider {
        FeedSourceProvider::new(NetworkSettings::default()).expect("valid defaults")
    }

    #[test]
    fn parses_rss_entries_into_normalized_content() {
        let xml = br#"<?xml version="1.0"?>
            <rss version="2.0">
              <channel>
                <title>Example</title>
                <link>https://example.com/</link>
                <description>Example feed</description>
                <item>
                  <title>Linux systems</title>
                  <link>/articles/linux</link>
                  <guid>article-1</guid>
                  <description>Learning about Linux.</description>
                  <category>Operating Systems</category>
                  <pubDate>Sat, 26 Dec 2026 00:00:00 +0000</pubDate>
                </item>
              </channel>
            </rss>"#;

        let items = provider().parse_bytes(&source(), xml, 10).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Linux systems");
        assert_eq!(items[0].canonical_url, "https://example.com/articles/linux");
        assert_eq!(items[0].external_id.as_deref(), Some("article-1"));
        assert_eq!(items[0].description.as_deref(), Some("Learning about Linux."));
        assert_eq!(items[0].categories[0].label, "Operating Systems");
        assert!(items[0].published_at.is_some());
    }

    #[test]
    fn parses_atom_entries() {
        let xml = br#"<?xml version="1.0"?>
            <feed xmlns="http://www.w3.org/2005/Atom">
              <title>Example Atom</title>
              <id>https://example.com/feed</id>
              <updated>2026-12-26T00:00:00Z</updated>
              <entry>
                <title>Atom article</title>
                <id>https://example.com/atom-article</id>
                <updated>2026-12-26T00:00:00Z</updated>
                <link rel="alternate" href="https://example.com/atom-article"/>
                <summary>Atom summary</summary>
                <author><name>Author One</name></author>
              </entry>
            </feed>"#;

        let items = provider().parse_bytes(&source(), xml, 10).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Atom article");
        assert_eq!(items[0].authors[0].name, "Author One");
        assert_eq!(items[0].description.as_deref(), Some("Atom summary"));
    }

    #[test]
    fn skips_entries_without_title_or_link() {
        let xml = br#"<rss version="2.0"><channel><title>Example</title>
            <item><link>https://example.com/no-title</link></item>
            <item><title>No link</title></item>
            </channel></rss>"#;

        let items = provider().parse_bytes(&source(), xml, 10).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn enforces_item_limit() {
        let xml = br#"<rss version="2.0"><channel><title>Example</title>
            <item><title>One</title><link>https://example.com/1</link></item>
            <item><title>Two</title><link>https://example.com/2</link></item>
            </channel></rss>"#;

        let items = provider().parse_bytes(&source(), xml, 1).unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn rejects_unsupported_provider_and_unsafe_feed_url() {
        let mut invalid_provider = source();
        invalid_provider.provider = "scraper".into();
        assert!(validate_source(&invalid_provider).is_err());
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("https://user:pass@example.com/feed").is_err());
        assert!(validate_http_url("http://127.0.0.1/feed").is_err());
        assert!(validate_http_url("http://[::1]/feed").is_err());
    }

    #[test]
    fn blocks_special_use_and_non_global_ip_ranges() {
        for address in [
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.10",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.10",
            "203.0.113.10",
            "240.0.0.1",
            "169.254.169.254",
        ] {
            assert!(
                validate_http_url(&format!("http://{address}/feed")).is_err(),
                "expected {address} to be blocked"
            );
        }

        for address in ["8.8.8.8", "1.1.1.1"] {
            assert!(
                validate_http_url(&format!("https://{address}/feed")).is_ok(),
                "expected {address} to be accepted"
            );
        }
    }

    #[test]
    fn blocks_non_global_ipv6_and_ipv4_mapped_addresses() {
        for address in [
            "[::]",
            "[::1]",
            "[fc00::1]",
            "[fe80::1]",
            "[ff02::1]",
            "[2001:db8::1]",
            "[2001:2::1]",
            "[2002::1]",
            "[3fff::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
        ] {
            assert!(
                validate_http_url(&format!("http://{address}/feed")).is_err(),
                "expected {address} to be blocked"
            );
        }

        assert!(validate_http_url("https://[2606:4700:4700::1111]/feed").is_ok());
    }

    #[test]
    fn validates_each_redirect_destination_and_prevents_https_downgrade() {
        let current = Url::parse("https://example.com/feed").unwrap();

        assert!(
            validate_redirect_url(&current, "http://127.0.0.1/internal").is_err()
        );
        assert!(
            validate_redirect_url(&current, "http://example.org/feed").is_err()
        );
        assert!(
            validate_redirect_url(&current, "file:///etc/passwd").is_err()
        );
        assert!(
            validate_redirect_url(&current, "https://user:pass@example.org/feed").is_err()
        );

        let safe = validate_redirect_url(&current, "../latest").unwrap();
        assert_eq!(safe.as_str(), "https://example.com/latest");
    }

    #[test]
    fn sanitizes_untrusted_html_in_feed_descriptions() {
        let xml = br#"<rss version="2.0"><channel><title>Example</title>
            <item>
              <title>Unsafe markup</title>
              <link>https://example.com/unsafe</link>
              <description><![CDATA[<p>Safe text</p><script>alert('xss')</script>]]></description>
            </item>
            </channel></rss>"#;

        let items = provider().parse_bytes(&source(), xml, 10).unwrap();
        assert_eq!(items.len(), 1);
        let description = items[0].description.as_deref().unwrap();
        assert!(description.contains("Safe text"));
        assert!(!description.contains("<script"));
    }

    #[test]
    fn rejects_oversized_feed_before_parsing() {
        let settings = NetworkSettings {
            max_response_bytes: 4,
            ..NetworkSettings::default()
        };
        let provider = FeedSourceProvider::new(settings).unwrap();
        assert!(provider.parse_bytes(&source(), b"<rss/>", 10).is_err());
    }
}
