use crate::domain::ContentItem;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualitySignal {
    pub name: String,
    pub points: u8,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityAssessment {
    /// Deterministic completeness/substance score, not a truth or safety rating.
    pub score: u8,
    pub signals: Vec<QualitySignal>,
}

pub(super) fn assess(item: &ContentItem) -> QualityAssessment {
    let mut signals = Vec::new();
    add(&mut signals, "title", 15, "A non-empty title is present.");
    add(&mut signals, "canonical_url", 15, "A canonical HTTP(S) URL is present.");

    if item.description.as_deref().is_some_and(|value| value.chars().count() >= 40) {
        add(&mut signals, "description", 10, "A useful-length description is available.");
    }
    if item.body.as_deref().is_some_and(|value| value.chars().count() >= 300) {
        add(&mut signals, "body", 25, "Substantial body text is available.");
    } else if item.body.is_some() || item.description.is_some() {
        add(&mut signals, "text", 10, "Some descriptive text is available.");
    }
    if !item.authors.is_empty() {
        add(&mut signals, "authors", 10, "At least one author is attributed.");
    }
    if !item.categories.is_empty() {
        add(&mut signals, "categories", 5, "At least one provider category is present.");
    }
    if item.published_at.is_some() {
        add(&mut signals, "publication_date", 10, "A publication timestamp is available.");
    }
    if item.language.is_some() {
        add(&mut signals, "language", 5, "Language metadata is available.");
    }

    let score = signals.iter().map(|signal| signal.points).sum::<u8>().min(100);
    QualityAssessment { score, signals }
}

fn add(signals: &mut Vec<QualitySignal>, name: &str, points: u8, explanation: &str) {
    signals.push(QualitySignal {
        name: name.into(),
        points,
        explanation: explanation.into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ContentItem, ContentType};

    #[test]
    fn quality_score_is_explainable_and_bounded() {
        let item = ContentItem::new(uuid::Uuid::new_v4(), "https://example.com", "Title", ContentType::Article);
        let assessment = assess(&item);
        assert_eq!(assessment.score, 30);
        assert!(assessment.score <= 100);
        assert!(assessment.signals.iter().any(|signal| signal.name == "canonical_url"));
    }
}
