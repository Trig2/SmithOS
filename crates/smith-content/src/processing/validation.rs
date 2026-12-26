use crate::{domain::ContentItem, errors::{ContentError, ContentResult}};
use super::deduplication::canonicalize_url;

/// Resource and shape limits applied at the common ingestion boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPolicy {
    pub max_title_chars: usize,
    pub max_url_chars: usize,
    pub max_description_chars: usize,
    pub max_body_chars: usize,
    pub max_authors: usize,
    pub max_categories: usize,
}

pub(super) fn normalize_and_validate(
    item: &mut ContentItem,
    policy: &ValidationPolicy,
) -> ContentResult<()> {
    item.title = normalize_inline(&item.title);
    if item.title.is_empty() {
        return Err(invalid("title cannot be empty"));
    }
    if item.title.chars().count() > policy.max_title_chars {
        return Err(invalid("title exceeds configured character limit"));
    }

    item.canonical_url = canonicalize_url(&item.canonical_url)?;
    if item.canonical_url.chars().count() > policy.max_url_chars {
        return Err(invalid("canonical URL exceeds configured character limit"));
    }

    if let Some(description) = item.description.as_mut() {
        *description = normalize_text(description);
        if description.is_empty() {
            item.description = None;
        } else if description.chars().count() > policy.max_description_chars {
            return Err(invalid("description exceeds configured character limit"));
        }
    }

    if let Some(body) = item.body.as_mut() {
        *body = normalize_text(body);
        if body.is_empty() {
            item.body = None;
        } else if body.chars().count() > policy.max_body_chars {
            return Err(invalid("body exceeds configured character limit"));
        }
    }

    if item.authors.len() > policy.max_authors {
        return Err(invalid("author count exceeds configured limit"));
    }
    if item.categories.len() > policy.max_categories {
        return Err(invalid("category count exceeds configured limit"));
    }

    item.external_id = item.external_id.take().map(|value| value.trim().to_owned()).filter(|value| !value.is_empty());
    item.language = item.language.take().map(|value| value.trim().to_ascii_lowercase()).filter(|value| !value.is_empty());

    for author in &mut item.authors {
        author.name = normalize_inline(&author.name);
        if author.name.is_empty() {
            return Err(invalid("author name cannot be empty"));
        }
    }
    for category in &mut item.categories {
        category.label = normalize_inline(&category.label);
        if category.label.is_empty() {
            return Err(invalid("category label cannot be empty"));
        }
    }

    item.validate().map_err(|error| invalid(error))
}

fn normalize_inline(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_text(value: &str) -> String {
    value.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n")
}

fn invalid(message: impl Into<String>) -> ContentError {
    ContentError::InvalidContent(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ContentItem, ContentType};

    #[test]
    fn rejects_oversized_body() {
        let mut item = ContentItem::new(uuid::Uuid::new_v4(), "https://example.com", "Title", ContentType::Article);
        item.body = Some("long body".into());
        let policy = ValidationPolicy { max_body_chars: 4, ..ValidationPolicy {
            max_title_chars: 20, max_url_chars: 100, max_description_chars: 100,
            max_body_chars: 100, max_authors: 10, max_categories: 10,
        }};
        assert!(normalize_and_validate(&mut item, &policy).is_err());
    }

    #[test]
    fn collapses_whitespace_without_joining_paragraphs() {
        assert_eq!(normalize_text("  First line  \n\n Second line "), "First line\nSecond line");
        assert_eq!(normalize_inline("  A   title  "), "A title");
    }
}
