use crate::domain::{RecommendationFeatures, RecommendationScoreBreakdown};
use crate::errors::{ContentError, ContentResult};

/// Relative importance of each normalized recommendation signal.
///
/// Weights are normalized by their sum when scoring, so callers may tune their
/// relative proportions without having to maintain an exact sum of 1.0.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RecommendationScoringWeights {
    pub relevance: f32,
    pub freshness: f32,
    pub quality: f32,
    pub novelty: f32,
    pub diversity: f32,
    pub exploration: f32,
}

impl Default for RecommendationScoringWeights {
    fn default() -> Self {
        Self {
            relevance: 0.35,
            freshness: 0.15,
            quality: 0.20,
            novelty: 0.10,
            diversity: 0.10,
            exploration: 0.10,
        }
    }
}

impl RecommendationScoringWeights {
    pub fn validate(&self) -> ContentResult<()> {
        let values = [
            self.relevance,
            self.freshness,
            self.quality,
            self.novelty,
            self.diversity,
            self.exploration,
        ];
        if values.iter().any(|weight| !weight.is_finite() || *weight < 0.0) {
            return Err(ContentError::Configuration(
                "recommendation weights must be finite and non-negative".into(),
            ));
        }
        if values.iter().all(|weight| *weight == 0.0) {
            return Err(ContentError::Configuration(
                "at least one recommendation weight must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    fn total(self) -> f64 {
        self.relevance as f64
            + self.freshness as f64
            + self.quality as f64
            + self.novelty as f64
            + self.diversity as f64
            + self.exploration as f64
    }
}

/// Deterministic scorer for already-normalized recommendation features.
#[derive(Debug, Clone, Copy)]
pub struct RecommendationScorer {
    weights: RecommendationScoringWeights,
}

impl Default for RecommendationScorer {
    fn default() -> Self {
        Self {
            weights: RecommendationScoringWeights::default(),
        }
    }
}

impl RecommendationScorer {
    pub fn new(weights: RecommendationScoringWeights) -> ContentResult<Self> {
        weights.validate()?;
        Ok(Self { weights })
    }

    pub fn weights(&self) -> RecommendationScoringWeights {
        self.weights
    }

    pub fn score(
        &self,
        features: RecommendationFeatures,
    ) -> ContentResult<RecommendationScoreBreakdown> {
        features.validate().map_err(|message| {
            ContentError::InvalidContent(format!("invalid recommendation features: {message}"))
        })?;

        let total_weight = self.weights.total();
        let relevance_contribution = (features.relevance as f64
            * self.weights.relevance as f64
            / total_weight) as f32;
        let freshness_contribution = (features.freshness as f64
            * self.weights.freshness as f64
            / total_weight) as f32;
        let quality_contribution = (features.quality as f64
            * self.weights.quality as f64
            / total_weight) as f32;
        let novelty_contribution = (features.novelty as f64
            * self.weights.novelty as f64
            / total_weight) as f32;
        let diversity_contribution = (features.diversity as f64
            * self.weights.diversity as f64
            / total_weight) as f32;
        let exploration_contribution = (features.exploration as f64
            * self.weights.exploration as f64
            / total_weight) as f32;
        let total = relevance_contribution
            + freshness_contribution
            + quality_contribution
            + novelty_contribution
            + diversity_contribution
            + exploration_contribution;

        Ok(RecommendationScoreBreakdown {
            relevance: features.relevance,
            freshness: features.freshness,
            quality: features.quality,
            novelty: features.novelty,
            diversity: features.diversity,
            exploration: features.exploration,
            relevance_contribution,
            freshness_contribution,
            quality_contribution,
            novelty_contribution,
            diversity_contribution,
            exploration_contribution,
            total: total.clamp(0.0, 1.0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features(value: f32) -> RecommendationFeatures {
        RecommendationFeatures {
            relevance: value,
            freshness: value,
            quality: value,
            novelty: value,
            diversity: value,
            exploration: value,
        }
    }

    #[test]
    fn default_weights_are_valid_and_normalized() {
        let scorer = RecommendationScorer::default();
        scorer.weights().validate().unwrap();
        let score = scorer.score(features(0.8)).unwrap();
        assert!((score.total - 0.8).abs() < f32::EPSILON * 4.0);
    }

    #[test]
    fn custom_weights_are_normalized_by_their_sum() {
        let scorer = RecommendationScorer::new(RecommendationScoringWeights {
            relevance: 7.0,
            freshness: 3.0,
            quality: 0.0,
            novelty: 0.0,
            diversity: 0.0,
            exploration: 0.0,
        })
        .unwrap();
        let score = scorer.score(RecommendationFeatures {
            relevance: 1.0,
            freshness: 0.0,
            quality: 0.0,
            novelty: 0.0,
            diversity: 0.0,
            exploration: 0.0,
        }).unwrap();
        assert!((score.total - 0.7).abs() < f32::EPSILON * 4.0);
        assert!((score.relevance_contribution - 0.7).abs() < f32::EPSILON * 4.0);
    }

    #[test]
    fn zero_weight_dimensions_do_not_contribute() {
        let scorer = RecommendationScorer::new(RecommendationScoringWeights {
            relevance: 1.0,
            freshness: 0.0,
            quality: 0.0,
            novelty: 0.0,
            diversity: 0.0,
            exploration: 0.0,
        }).unwrap();
        let score = scorer.score(RecommendationFeatures {
            relevance: 0.6,
            freshness: 1.0,
            quality: 1.0,
            novelty: 1.0,
            diversity: 1.0,
            exploration: 1.0,
        }).unwrap();
        assert!((score.total - 0.6).abs() < f32::EPSILON * 4.0);
    }

    #[test]
    fn rejects_negative_non_finite_and_all_zero_weights() {
        let negative = RecommendationScoringWeights {
            relevance: -0.1,
            ..RecommendationScoringWeights::default()
        };
        assert!(RecommendationScorer::new(negative).is_err());

        let non_finite = RecommendationScoringWeights {
            quality: f32::NAN,
            ..RecommendationScoringWeights::default()
        };
        assert!(RecommendationScorer::new(non_finite).is_err());

        let zero = RecommendationScoringWeights {
            relevance: 0.0,
            freshness: 0.0,
            quality: 0.0,
            novelty: 0.0,
            diversity: 0.0,
            exploration: 0.0,
        };
        assert!(RecommendationScorer::new(zero).is_err());
    }

    #[test]
    fn rejects_out_of_range_and_non_finite_features() {
        let scorer = RecommendationScorer::default();
        assert!(scorer.score(RecommendationFeatures {
            relevance: 1.1,
            ..features(0.5)
        }).is_err());
        assert!(scorer.score(RecommendationFeatures {
            freshness: f32::INFINITY,
            ..features(0.5)
        }).is_err());
    }

    #[test]
    fn breakdown_preserves_raw_signals_and_each_contribution() {
        let scorer = RecommendationScorer::default();
        let score = scorer.score(RecommendationFeatures {
            relevance: 1.0,
            freshness: 0.5,
            quality: 0.8,
            novelty: 0.4,
            diversity: 0.6,
            exploration: 0.2,
        }).unwrap();

        assert_eq!(score.relevance, 1.0);
        assert_eq!(score.freshness, 0.5);
        assert!(score.relevance_contribution > score.freshness_contribution);
        assert!((score.total
            - (score.relevance_contribution
                + score.freshness_contribution
                + score.quality_contribution
                + score.novelty_contribution
                + score.diversity_contribution
                + score.exploration_contribution))
            .abs() < f32::EPSILON * 4.0);
        assert!((0.0..=1.0).contains(&score.total));
    }
}
