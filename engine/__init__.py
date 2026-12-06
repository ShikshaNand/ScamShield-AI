"""ScamShield AI hybrid detection engine package."""

__version__ = "1.0.0"

__all__ = [
    "analyze_content",
    "get_classifier",
    "SAMPLE_SCENARIOS",
    "CATEGORIES",
    "CATEGORY_LABELS",
]


def __getattr__(name: str):
    if name == "analyze_content":
        from engine.analyzer import analyze_content
        return analyze_content
    if name == "get_classifier":
        from engine.ml_classifier import get_classifier
        return get_classifier
    if name in {"SAMPLE_SCENARIOS", "CATEGORIES", "CATEGORY_LABELS"}:
        from engine import corpus
        return getattr(corpus, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
