"""Preserve chat metadata during partial edits; model fallback execution is retired."""


def preserve_secondary_model(stored, patch, updated):
    """Old clients omit the historical key; only an explicit value changes it."""
    saved = stored.get("params") or {}
    incoming = patch.get("params")
    if (isinstance(saved, dict) and isinstance(incoming, dict)
            and "fallback_model_id" in saved
            and "fallback_model_id" not in incoming):
        return {**updated, "params": {
            **incoming, "fallback_model_id": saved["fallback_model_id"]
        }}
    return updated
