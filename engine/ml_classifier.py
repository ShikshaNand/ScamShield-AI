"""Hybrid TF-IDF + Logistic Regression ML classifier for ScamShield AI."""

from __future__ import annotations

from collections import Counter
from functools import lru_cache
import time
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline

from engine.corpus import CATEGORIES, CATEGORY_LABELS, TRAINING_CORPUS


_FILLER_STOPWORDS: list[str] = [
    "a",
    "about",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "been",
    "by",
    "can",
    "could",
    "for",
    "from",
    "had",
    "has",
    "have",
    "he",
    "her",
    "his",
    "in",
    "into",
    "is",
    "it",
    "its",
    "just",
    "me",
    "my",
    "of",
    "on",
    "or",
    "our",
    "out",
    "she",
    "so",
    "that",
    "the",
    "their",
    "them",
    "they",
    "this",
    "to",
    "up",
    "us",
    "was",
    "we",
    "were",
    "with",
    "would",
]

_WORD_FEATURE_WEIGHT = 2.0
_CHAR_FEATURE_WEIGHT = 1.5


def _build_feature_union() -> FeatureUnion:
    """Create a fresh FeatureUnion of word (1-2) and char_wb (3-5) TF-IDF vectorizers."""
    return FeatureUnion(
        transformer_list=[
            (
                "word",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    lowercase=True,
                    strip_accents="unicode",
                    sublinear_tf=True,
                    stop_words=_FILLER_STOPWORDS,
                    min_df=1,
                    max_features=12000,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    lowercase=True,
                    sublinear_tf=True,
                    min_df=2,
                    max_features=20000,
                ),
            ),
        ],
        transformer_weights={
            "word": _WORD_FEATURE_WEIGHT,
            "char": _CHAR_FEATURE_WEIGHT,
        },
    )


def _normalize_text(text: Any) -> str:
    """Safely normalize potentially missing or non-string inputs into clean text."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        return text.decode("utf-8", errors="ignore").strip()
    if not isinstance(text, str):
        return ""
    return text.strip()


def _resolve_prediction(
    classes: list[str] | tuple[str, ...],
    probs: np.ndarray,
) -> tuple[str, float, float]:
    """Compute (predicted_category, scam_prob, legit_prob) from class probabilities."""
    legit_idx = classes.index("legitimate")
    legit_prob = float(np.clip(probs[legit_idx], 0.0, 1.0))
    scam_prob = float(np.clip(1.0 - legit_prob, 0.0, 1.0))

    best_idx = int(np.argmax(probs))
    pred_cat = str(classes[best_idx])
    return pred_cat, scam_prob, legit_prob


def _clone_prediction(pred: dict[str, Any]) -> dict[str, Any]:
    """Return a defensive copy of a prediction dict so cached results stay immutable."""
    return {
        "scam_probability": pred["scam_probability"],
        "legitimate_probability": pred["legitimate_probability"],
        "predicted_category": pred["predicted_category"],
        "predicted_category_label": pred["predicted_category_label"],
        "category_probabilities": dict(pred["category_probabilities"]),
        "top_risk_tokens": [dict(item) for item in pred["top_risk_tokens"]],
        "top_safe_tokens": [dict(item) for item in pred["top_safe_tokens"]],
        "model_name": pred["model_name"],
    }


class ScamMLClassifier:
    """Leak-free TF-IDF scam classifier with validation benchmarking and token attributions."""

    def __init__(self, corpus: list[dict[str, str]] | None = None) -> None:
        raw_corpus = corpus if corpus is not None else TRAINING_CORPUS
        validated_corpus = [
            {"text": str(row["text"]).strip(), "category": str(row["category"])}
            for row in raw_corpus
            if isinstance(row, dict)
            and str(row.get("text", "")).strip()
            and row.get("category") in CATEGORIES
        ]
        if not validated_corpus:
            raise ValueError("TRAINING_CORPUS cannot be empty.")

        texts = [row["text"] for row in validated_corpus]
        labels = [row["category"] for row in validated_corpus]

        class_counts = Counter(labels)
        self._class_distribution: dict[str, int] = {
            cat: int(class_counts.get(cat, 0)) for cat in CATEGORIES
        }
        self._corpus_size: int = len(validated_corpus)

        # Strict stratified split BEFORE fitting any TF-IDF vectorizer.
        x_train, x_val, y_train, y_val = train_test_split(
            texts,
            labels,
            test_size=0.22,
            stratify=labels,
            random_state=42,
        )
        self._train_size: int = len(x_train)
        self._val_size: int = len(x_val)

        eval_features = _build_feature_union()
        x_train_vec = eval_features.fit_transform(x_train)
        x_val_vec = eval_features.transform(x_val)

        candidates = [
            (
                "logistic_regression",
                "LogisticRegression (C=2.5, balanced, Word 1-2 + Char 3-5 TF-IDF)",
                LogisticRegression(C=2.5, class_weight="balanced", max_iter=1000, random_state=42),
            ),
            (
                "multinomial_nb",
                "MultinomialNB Baseline (Word 1-2 + Char 3-5 TF-IDF)",
                MultinomialNB(),
            ),
        ]

        eval_results: list[dict[str, Any]] = []
        for key, display_name, estimator in candidates:
            estimator.fit(x_train_vec, y_train)
            metrics, cm_matrix = self._evaluate_on_split(
                estimator=estimator,
                vectorizer=eval_features,
                x_val=x_val,
                x_val_vec=x_val_vec,
                y_val=y_val,
            )
            eval_results.append(
                {
                    "key": key,
                    "model": display_name,
                    "metrics": metrics,
                    "confusion_matrix": cm_matrix,
                }
            )

        # Select top performer prioritizing binary scam F1, then 6-class macro F1 and PR-AUC.
        best_entry = max(
            eval_results,
            key=lambda item: (
                item["metrics"]["scam_f1"],
                item["metrics"]["macro_f1"],
                item["metrics"]["pr_auc"],
                1 if item["key"] == "logistic_regression" else 0,
            ),
        )
        self._selected_key: str = str(best_entry["key"])
        self.model_name: str = str(best_entry["model"])
        self._selected_metrics: dict[str, float] = {
            "accuracy": best_entry["metrics"]["accuracy"],
            "macro_f1": best_entry["metrics"]["macro_f1"],
            "scam_precision": best_entry["metrics"]["scam_precision"],
            "scam_recall": best_entry["metrics"]["scam_recall"],
            "scam_f1": best_entry["metrics"]["scam_f1"],
            "pr_auc": best_entry["metrics"]["pr_auc"],
        }
        self._confusion_matrix: list[list[int]] = best_entry["confusion_matrix"]
        self._model_comparison: list[dict[str, Any]] = [
            {
                "model": item["model"],
                "accuracy": item["metrics"]["accuracy"],
                "macro_f1": item["metrics"]["macro_f1"],
                "scam_f1": item["metrics"]["scam_f1"],
                "pr_auc": item["metrics"]["pr_auc"],
                "latency_ms": item["metrics"]["latency_ms"],
                "selected": item["key"] == self._selected_key,
            }
            for item in eval_results
        ]

        # Fit final production pipeline on the validated corpus using the winning architecture.
        prod_estimator = (
            LogisticRegression(C=2.5, class_weight="balanced", max_iter=1000, random_state=42)
            if self._selected_key == "logistic_regression"
            else MultinomialNB()
        )
        self._pipeline: Pipeline = Pipeline(
            steps=[
                ("features", _build_feature_union()),
                ("clf", prod_estimator),
            ]
        )
        self._pipeline.fit(texts, labels)

        # Pre-slice word vocabulary & class weight matrices once at init for sparse attribution lookup.
        features: FeatureUnion = self._pipeline.named_steps["features"]
        clf = self._pipeline.named_steps["clf"]
        self._word_vec: TfidfVectorizer = dict(features.transformer_list)["word"]
        self._word_feature_names: tuple[str, ...] = tuple(
            str(name) for name in self._word_vec.get_feature_names_out()
        )
        n_word = len(self._word_feature_names)
        self._classes: tuple[str, ...] = tuple(str(c) for c in clf.classes_)
        self._cat_class_indices: dict[str, int] = {
            cat: self._classes.index(cat) for cat in CATEGORIES
        }
        self._legit_idx: int = self._cat_class_indices["legitimate"]
        self._scam_indices: tuple[int, ...] = tuple(
            i for i, cat in enumerate(self._classes) if cat != "legitimate"
        )
        raw_weights = (
            clf.coef_[:, :n_word]
            if hasattr(clf, "coef_")
            else clf.feature_log_prob_[:, :n_word]
        )
        word_weight_matrix = np.asarray(raw_weights, dtype=np.float64)
        self._legit_word_weights: np.ndarray = word_weight_matrix[self._legit_idx].copy()
        self._scam_word_matrix: np.ndarray = word_weight_matrix[list(self._scam_indices)].copy()
        self._cached_predict = lru_cache(maxsize=256)(self._predict_uncached)

    @staticmethod
    def _evaluate_on_split(
        estimator: Any,
        vectorizer: FeatureUnion,
        x_val: list[str],
        x_val_vec: Any,
        y_val: list[str],
    ) -> tuple[dict[str, float], list[list[int]]]:
        """Evaluate a trained estimator on held-out validation vectors without refitting."""
        classes = [str(c) for c in estimator.classes_]

        # Measure per-sample inference latency across validation samples.
        t0 = time.perf_counter()
        for sample_text in x_val:
            vec = vectorizer.transform([sample_text])
            estimator.predict_proba(vec)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latency_ms = round(elapsed_ms / max(len(x_val), 1), 3)

        proba_matrix = estimator.predict_proba(x_val_vec)
        y_pred: list[str] = []
        y_scam_scores: list[float] = []
        for probs in proba_matrix:
            pred_cat, scam_prob, _ = _resolve_prediction(classes, probs)
            y_pred.append(pred_cat)
            y_scam_scores.append(scam_prob)

        y_true_bin = [1 if cat != "legitimate" else 0 for cat in y_val]
        y_pred_bin = [1 if cat != "legitimate" else 0 for cat in y_pred]

        accuracy = round(float(accuracy_score(y_val, y_pred)), 4)
        macro_f1 = round(float(f1_score(y_val, y_pred, average="macro", zero_division=0)), 4)
        scam_precision = round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4)
        scam_recall = round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4)
        scam_f1 = round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4)
        pr_auc = round(float(average_precision_score(y_true_bin, y_scam_scores)), 4)

        # Binary confusion matrix ordered as [[TP_scam, FN_scam], [FP_scam, TN_legit]].
        cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[1, 0])
        cm_list = [[int(cm[0][0]), int(cm[0][1])], [int(cm[1][0]), int(cm[1][1])]]

        metrics = {
            "accuracy": accuracy,
            "macro_f1": macro_f1,
            "scam_precision": scam_precision,
            "scam_recall": scam_recall,
            "scam_f1": scam_f1,
            "pr_auc": pr_auc,
            "latency_ms": latency_ms,
        }
        return metrics, cm_list

    def _extract_token_attributions(
        self,
        text: str,
        probs: np.ndarray,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Compute top risk and protective word n-gram contributors via sparse column indexing."""
        x_word = self._word_vec.transform([text])
        x_word.eliminate_zeros()
        nonzero_cols = x_word.indices
        if len(nonzero_cols) == 0:
            return [], []

        scam_probs = np.array([float(probs[i]) for i in self._scam_indices], dtype=np.float64)
        scam_prob_sum = float(scam_probs.sum())
        if scam_prob_sum > 1e-9:
            scam_weights = scam_probs / scam_prob_sum
        else:
            scam_weights = np.full(
                len(self._scam_indices),
                1.0 / max(len(self._scam_indices), 1),
                dtype=np.float64,
            )

        # Index only active nonzero columns so full vocabulary arrays are never copied.
        active_scam_weights = scam_weights @ self._scam_word_matrix[:, nonzero_cols]
        active_legit_weights = self._legit_word_weights[nonzero_cols]
        tfidf_vals = x_word.data * _WORD_FEATURE_WEIGHT
        contribs = tfidf_vals * (active_scam_weights - active_legit_weights)

        risk_tokens: list[dict[str, Any]] = []
        safe_tokens: list[dict[str, Any]] = []

        for col_idx, contrib_raw in zip(nonzero_cols, contribs):
            contrib = float(contrib_raw)
            token_str = self._word_feature_names[int(col_idx)]
            if contrib > 0.001:
                risk_tokens.append({"token": token_str, "weight": round(contrib, 4)})
            elif contrib < -0.001:
                safe_tokens.append({"token": token_str, "weight": round(-contrib, 4)})

        risk_tokens.sort(key=lambda item: (-item["weight"], item["token"]))
        safe_tokens.sort(key=lambda item: (-item["weight"], item["token"]))
        return risk_tokens[:8], safe_tokens[:6]

    def _predict_uncached(self, clean_text: str) -> dict[str, Any]:
        """Compute full ML classification and token attributions for normalized non-empty text."""
        probs = self._pipeline.predict_proba([clean_text])[0]
        pred_cat, scam_prob_raw, _ = _resolve_prediction(self._classes, probs)
        scam_prob = round(scam_prob_raw, 4)
        legit_prob = round(1.0 - scam_prob, 4)

        category_probabilities = {
            cat: round(float(probs[self._cat_class_indices[cat]]), 4)
            for cat in CATEGORIES
        }
        top_risk_tokens, top_safe_tokens = self._extract_token_attributions(
            text=clean_text,
            probs=probs,
        )

        return {
            "scam_probability": scam_prob,
            "legitimate_probability": legit_prob,
            "predicted_category": pred_cat,
            "predicted_category_label": CATEGORY_LABELS[pred_cat],
            "category_probabilities": category_probabilities,
            "top_risk_tokens": top_risk_tokens,
            "top_safe_tokens": top_safe_tokens,
            "model_name": self.model_name,
        }

    def predict(self, text: str) -> dict[str, Any]:
        """Predict scam probability, category distribution, and token attributions."""
        clean_text = _normalize_text(text)
        if not clean_text:
            neutral_probs = {cat: (1.0 if cat == "legitimate" else 0.0) for cat in CATEGORIES}
            return {
                "scam_probability": 0.0,
                "legitimate_probability": 1.0,
                "predicted_category": "legitimate",
                "predicted_category_label": CATEGORY_LABELS["legitimate"],
                "category_probabilities": neutral_probs,
                "top_risk_tokens": [],
                "top_safe_tokens": [],
                "model_name": self.model_name,
            }

        return _clone_prediction(self._cached_predict(clean_text))

    def get_model_card(self) -> dict[str, Any]:
        """Return validation benchmarks, corpus stats, and model comparison metadata."""
        return {
            "model_name": self.model_name,
            "corpus_size": self._corpus_size,
            "train_size": self._train_size,
            "val_size": self._val_size,
            "class_distribution": dict(self._class_distribution),
            "featurization": "FeatureUnion: Word TF-IDF (1-2 n-grams) + Char_WB TF-IDF (3-5 n-grams)",
            "strict_split_before_fit": True,
            "selected_model_metrics": dict(self._selected_metrics),
            "model_comparison": [dict(row) for row in self._model_comparison],
            "confusion_matrix": {
                "labels": ["scam", "legitimate"],
                "matrix": [list(row) for row in self._confusion_matrix],
            },
        }


@lru_cache(maxsize=1)
def get_classifier() -> ScamMLClassifier:
    """Return a cached singleton instance of ScamMLClassifier."""
    return ScamMLClassifier()
