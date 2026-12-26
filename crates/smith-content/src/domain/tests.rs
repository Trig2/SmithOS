use super::*;
use uuid::Uuid;

#[test]
fn content_supports_missing_metadata_and_round_trips() {
    let source = ContentSource::new("Example", "https://example.test", "rss");
    let item = ContentItem::new(source.id, "https://example.test/post", "A post", ContentType::Article);
    assert!(item.description.is_none());
    assert!(item.validate().is_ok());
    let json = serde_json::to_string(&item).unwrap();
    let decoded: ContentItem = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, item);
}
#[test]
fn categories_are_dynamic_strings() {
    let category = ContentCategory::new("A topic never known before", CategoryOrigin::Inferred);
    assert_eq!(category.label, "A topic never known before");
}
#[test]
fn interest_origin_distinguishes_explicit_and_inferred() {
    let explicit = InterestOrigin::ExplicitUser;
    let inferred = InterestOrigin::InferredFromInteraction { interaction_id: Uuid::new_v4() };
    assert_ne!(explicit, inferred);
}
#[test]
fn interest_signals_preserve_polarity_and_validate_strength() {
    let id = Uuid::new_v4();
    let positive = InterestSignal::new(id, SignalPolarity::Positive, 0.8, InterestOrigin::ExplicitUser).unwrap();
    let negative = InterestSignal::new(id, SignalPolarity::Negative, 0.4, InterestOrigin::ExplicitUser).unwrap();
    assert_eq!(positive.polarity, SignalPolarity::Positive);
    assert_eq!(negative.polarity, SignalPolarity::Negative);
    assert!(InterestSignal::new(id, SignalPolarity::Positive, 1.2, InterestOrigin::ExplicitUser).is_err());
}
#[test]
fn interactions_preserve_provenance() {
    let interaction = ContentInteraction::new(Uuid::new_v4(), InteractionKind::Opened, InteractionProvenance::ExplicitUserAction);
    let json = serde_json::to_string(&interaction).unwrap();
    let decoded: ContentInteraction = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, interaction);
}
#[test]
fn recommendation_keeps_explanation() {
    let interest_id = Uuid::new_v4();
    let recommendation = ContentRecommendation::new(Uuid::new_v4(), 0.9, vec![RecommendationReason::InterestMatch { interest_id, description: "Matches a learned interest".into() }]).unwrap();
    assert_eq!(recommendation.reasons.len(), 1);
    assert!(ContentRecommendation::new(Uuid::new_v4(), 1.5, Vec::new()).is_err());
}
