use crate::{domain::ContentItem, errors::{ContentError, ContentResult}};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateReason {
    CanonicalUrl,
    SourceExternalId,
    ContentFingerprint,
    RepeatedWithinBatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateMatch {
    pub incoming_id: String,
    pub existing_id: String,
    pub reason: DuplicateReason,
}

impl DuplicateMatch {
    pub(super) fn for_item(item: &ContentItem, reason: DuplicateReason) -> Self {
        Self {
            incoming_id: item.id.to_string(),
            existing_id: item.id.to_string(),
            reason,
        }
    }
}

pub(super) fn find_duplicate(item: &ContentItem, existing: &[ContentItem]) -> Option<DuplicateMatch> {
    existing.iter().find_map(|candidate| compare(item, candidate))
}

pub(super) fn compare(incoming: &ContentItem, existing: &ContentItem) -> Option<DuplicateMatch> {
    let reason = if canonicalize_url(&incoming.canonical_url).ok()? == canonicalize_url(&existing.canonical_url).ok()? {
        Some(DuplicateReason::CanonicalUrl)
    } else if incoming.source_id == existing.source_id
        && incoming.external_id.as_deref().is_some()
        && incoming.external_id == existing.external_id
    {
        Some(DuplicateReason::SourceExternalId)
    } else if let (Some(left), Some(right)) = (content_fingerprint(incoming), content_fingerprint(existing)) {
        (left == right).then_some(DuplicateReason::ContentFingerprint)
    } else {
        None
    }?;

    Some(DuplicateMatch {
        incoming_id: incoming.id.to_string(),
        existing_id: existing.id.to_string(),
        reason,
    })
}

pub(super) fn identity_keys(item: &ContentItem) -> Vec<String> {
    let mut keys = vec![format!("url:{}", canonicalize_url(&item.canonical_url).unwrap_or_default())];
    if let Some(external_id) = item.external_id.as_deref().filter(|value| !value.is_empty()) {
        keys.push(format!("external:{}:{external_id}", item.source_id));
    }
    if let Some(fingerprint) = content_fingerprint(item) {
        keys.push(format!("fingerprint:{fingerprint:016x}"));
    }
    keys
}

pub(super) fn canonicalize_url(raw: &str) -> ContentResult<String> {
    let mut url = Url::parse(raw)
        .map_err(|error| ContentError::InvalidContent(format!("invalid canonical URL: {error}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ContentError::InvalidContent("canonical URL must use HTTP or HTTPS".into()));
    }
    url.set_fragment(None);
    let tracking: Vec<String> = url.query_pairs()
        .filter_map(|(key, _)| {
            let key = key.to_ascii_lowercase();
            (key.starts_with("utm_") || matches!(key.as_str(), "fbclid" | "gclid" | "mc_cid" | "mc_eid"))
                .then_some(key)
        })
        .collect();
    if !tracking.is_empty() {
        let retained: Vec<(String, String)> = url.query_pairs()
            .filter(|(key, _)| {
                let key = key.to_ascii_lowercase();
                !(key.starts_with("utm_") || matches!(key.as_str(), "fbclid" | "gclid" | "mc_cid" | "mc_eid"))
            })
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        url.set_query(None);
        if !retained.is_empty() {
            url.query_pairs_mut().extend_pairs(retained);
        }
    }
    Ok(url.to_string())
}

fn content_fingerprint(item: &ContentItem) -> Option<u64> {
    let title = item.title.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let text = item.body.as_deref().or(item.description.as_deref())?;
    let normalized_text = text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    if normalized_text.chars().count() < 80 {
        return None;
    }
    let input = format!("{title}\n{normalized_text}");
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ContentItem, ContentType};

    #[test]
    fn removes_tracking_parameters_and_fragments() {
        assert_eq!(
            canonicalize_url("https://EXAMPLE.com/post?utm_source=x&id=7#part").unwrap(),
            "https://example.com/post?id=7"
        );
    }

    #[test]
    fn does_not_treat_different_sources_external_ids_as_duplicates() {
        let mut left = ContentItem::new(uuid::Uuid::new_v4(), "https://a.example/1", "One", ContentType::Article);
        let mut right = ContentItem::new(uuid::Uuid::new_v4(), "https://b.example/2", "Two", ContentType::Article);
        left.external_id = Some("42".into());
        right.external_id = Some("42".into());
        assert!(compare(&left, &right).is_none());
    }
}
