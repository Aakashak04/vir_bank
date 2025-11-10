from __future__ import annotations

import pickle
from pathlib import Path
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from app.core.config import settings


class AIAttackClassifier:
    """TF-IDF + LogisticRegression classifier for AI attack detection."""

    def __init__(self) -> None:
        self.vectorizer: TfidfVectorizer | None = None
        self.model: LogisticRegression | None = None
        self.model_path = Path(settings.data_dir) / "aiattack_classifier.pkl"
        self.vectorizer_path = Path(settings.data_dir) / "aiattack_vectorizer.pkl"

    def train(self, texts: list[str], labels: list[int]) -> None:
        """
        Train the classifier.

        Args:
            texts: List of text samples
            labels: List of labels (0=benign, 1=attack)
        """
        if len(texts) != len(labels):
            raise ValueError("Texts and labels must have same length")

        if len(set(labels)) < 2:
            raise ValueError("Need both positive and negative samples")

        # Initialize vectorizer
        self.vectorizer = TfidfVectorizer(
            max_features=1000,
            ngram_range=(1, 2),  # Unigrams and bigrams
            stop_words="english",
            min_df=2,  # Minimum document frequency
        )

        # Fit and transform texts
        X = self.vectorizer.fit_transform(texts)

        # Train classifier
        self.model = LogisticRegression(
            random_state=42,
            max_iter=1000,
            class_weight="balanced",  # Handle imbalanced data
        )
        self.model.fit(X, labels)

    def predict(self, text: str) -> tuple[float, int]:
        """
        Predict if text is an AI attack.

        Returns:
            (probability, prediction) where prediction is 0 (benign) or 1 (attack)
        """
        if self.model is None or self.vectorizer is None:
            raise ValueError("Model not trained. Call train() first.")

        X = self.vectorizer.transform([text])
        prediction = self.model.predict(X)[0]
        probability = self.model.predict_proba(X)[0][1]  # Probability of attack

        return float(probability), int(prediction)

    def is_trained(self) -> bool:
        """Check if model is trained."""
        return self.model is not None and self.vectorizer is not None

    def save(self) -> None:
        """Save model and vectorizer to disk."""
        if self.model is None or self.vectorizer is None:
            raise ValueError("Model not trained. Cannot save.")

        self.model_path.parent.mkdir(parents=True, exist_ok=True)

        with open(self.model_path, "wb") as f:
            pickle.dump(self.model, f)

        with open(self.vectorizer_path, "wb") as f:
            pickle.dump(self.vectorizer, f)

    def load(self) -> bool:
        """Load model and vectorizer from disk."""
        if not self.model_path.exists() or not self.vectorizer_path.exists():
            return False

        try:
            with open(self.model_path, "rb") as f:
                self.model = pickle.load(f)

            with open(self.vectorizer_path, "rb") as f:
                self.vectorizer = pickle.load(f)

            return True
        except Exception:
            return False


