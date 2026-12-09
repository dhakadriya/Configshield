"""Explanation layer.

The AI never detects or decides anything: it only rewrites an already-verified finding in plain
language. Without an LLM configured, a built-in explanation is produced from the rule itself.
"""
from __future__ import annotations

import json
import os

import requests

from .config import load_config
from .models import Finding
from .policies import get_rule

PROMPT = """You are a security assistant inside ConfigShield, a configuration assessment tool.
The finding below was ALREADY verified by a deterministic policy engine. Do not question or change
the verdict and do not invent new findings. Explain it for a system administrator in Markdown with
exactly these sections: ## Issue, ## Why it matters, ## How an attacker could exploit it,
## How to fix it (include exact commands or config lines), ## How to verify the fix, ## Best practice.
Keep it under 300 words. Use only the facts given.

Finding (JSON):
{payload}
"""


def _payload(f: Finding) -> dict:
    r = get_rule(f.rule_id)
    return {
        "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "asset_type": f.asset.type,
        "observed": f.observed, "expected": f.expected, "risk_score": f.risk_score,
        "impact": r.impact if r else "", "attack": r.attack if r else "",
        "remediation": r.remediation if r else "", "fix_commands": r.fix_commands if r else [],
        "references": r.references if r else {},
        # NOTE: hostnames, IPs, raw evidence and credentials are deliberately NOT sent to the LLM.
    }


def template_explanation(f: Finding) -> str:
    r = get_rule(f.rule_id)
    refs = ", ".join(f"{k.upper()} {v}" for k, v in (r.references if r else {}).items())
    cmds = "\n".join(f"    {c}" for c in (r.fix_commands if r else []))
    return "\n".join([
        f"## Issue\n{f.title}. Observed **{f.observed}**, expected **{f.expected}**.",
        f"## Why it matters\n{r.impact if r else ''}",
        f"## How an attacker could exploit it\n{r.attack if r else ''}",
        f"## How to fix it\n{r.remediation if r else ''}" + (f"\n\n{cmds}" if cmds else ""),
        f"## How to verify the fix\nApply the fix, then run `configshield verify {f.id}`. "
        "ConfigShield re-collects the evidence and marks the finding Verified if the check now passes.",
        f"## Best practice\nTrack this control against: {refs or 'your security baseline'}.",
    ])


def llm_explanation(f: Finding) -> str:
    cfg = load_config().llm
    key = os.environ.get(cfg.api_key_env, "")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    body = {"model": cfg.model, "temperature": 0.2,
            "messages": [{"role": "user", "content": PROMPT.format(payload=json.dumps(_payload(f), indent=2))}]}
    resp = requests.post(cfg.base_url.rstrip("/") + "/chat/completions", headers=headers, json=body, timeout=60)
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"].strip()


def explain(f: Finding, refresh: bool = False) -> tuple[str, str]:
    """Returns (markdown, source). Cached on the finding until its evidence changes."""
    if f.explanation and not refresh:
        return f.explanation, f.explanation_source or "cache"
    cfg = load_config().llm
    text, source = None, "built-in"
    if cfg.provider != "none":
        try:
            text, source = llm_explanation(f), f"llm:{cfg.model}"
        except Exception as e:  # noqa: BLE001 - fall back, never fail the user
            text = template_explanation(f) + f"\n\n_(AI explanation unavailable: {type(e).__name__}; showing built-in text.)_"
    if text is None:
        text = template_explanation(f)
    f.explanation, f.explanation_source = text, source
    return text, source
