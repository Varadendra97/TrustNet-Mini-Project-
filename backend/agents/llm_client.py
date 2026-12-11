"""Provider-agnostic, advisory-only LLM client for TrustNet AI 2.0.

Supports OpenAI-compatible, Anthropic, Gemini, and Ollama HTTP endpoints using
``httpx`` (already in requirements.txt), with strict timeouts, token/latency
budgets, structured JSON validation, and graceful fallback when disabled or
unavailable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import re
import time
from typing import Any, Callable

import httpx

_TRUTHY = {"1", "true", "yes", "on"}
SUPPORTED_PROVIDERS = {"openai", "anthropic", "gemini", "ollama", "none"}


def is_llm_enabled() -> bool:
    """Return True only when TRUSTNET_LLM_ENABLED is explicitly enabled."""
    return os.environ.get("TRUSTNET_LLM_ENABLED", "false").strip().lower() in _TRUTHY


@dataclass(frozen=True)
class LLMConfig:
    """Runtime configuration and budgets for advisory LLM calls."""

    enabled: bool = False
    provider: str = "openai"
    model: str = "gpt-4o-mini"
    api_key: str = ""
    base_url: str = ""
    timeout_seconds: float = 8.0
    max_tokens: int = 512
    max_latency_ms: int = 8000
    temperature: float = 0.1

    @classmethod
    def from_env(cls) -> "LLMConfig":
        provider = os.environ.get("TRUSTNET_LLM_PROVIDER", "openai").strip().lower()
        if provider not in SUPPORTED_PROVIDERS:
            provider = "openai"
        api_key = (
            os.environ.get("TRUSTNET_LLM_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("ANTHROPIC_API_KEY")
            or os.environ.get("GEMINI_API_KEY")
            or ""
        ).strip()
        default_models = {
            "openai": "gpt-4o-mini",
            "anthropic": "claude-3-5-haiku-latest",
            "gemini": "gemini-2.0-flash",
            "ollama": "gemma3:1b",
            "none": "",
        }
        model = os.environ.get("TRUSTNET_LLM_MODEL", default_models.get(provider, "")).strip()
        base_url = os.environ.get("TRUSTNET_LLM_BASE_URL", "").strip()
        timeout_s = max(0.5, float(os.environ.get("TRUSTNET_LLM_TIMEOUT_SECONDS", "8.0")))
        max_tokens = max(64, min(4096, int(os.environ.get("TRUSTNET_LLM_MAX_TOKENS", "280"))))
        max_latency_ms = max(500, int(os.environ.get("TRUSTNET_LLM_MAX_LATENCY_MS", "8000")))
        return cls(
            enabled=is_llm_enabled(),
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_seconds=timeout_s,
            max_tokens=max_tokens,
            max_latency_ms=max_latency_ms,
        )

    @classmethod
    def for_copilot(cls) -> "LLMConfig":
        """Build Copilot LLM config defaulting to local Ollama (llama3.1:8b)."""
        ollama_flag = os.environ.get("TRUSTNET_OLLAMA_ENABLED", "false").strip().lower() in _TRUTHY
        enabled = is_llm_enabled() or ollama_flag
        raw_provider = os.environ.get("TRUSTNET_LLM_PROVIDER", "").strip().lower()
        provider = raw_provider if raw_provider in SUPPORTED_PROVIDERS else "ollama"
        if provider == "ollama":
            model = (
                os.environ.get("TRUSTNET_OLLAMA_MODEL")
                or os.environ.get("TRUSTNET_LLM_MODEL")
                or "gemma3:1b"
            ).strip()
            base_url = (
                os.environ.get("TRUSTNET_OLLAMA_URL")
                or os.environ.get("TRUSTNET_LLM_BASE_URL")
                or "http://127.0.0.1:11434"
            ).strip()
            api_key = ""
        else:
            base_cfg = cls.from_env()
            model = base_cfg.model
            base_url = base_cfg.base_url
            api_key = base_cfg.api_key
        timeout_s = max(0.5, float(os.environ.get("TRUSTNET_LLM_TIMEOUT_SECONDS", "8.0")))
        max_tokens = max(64, min(4096, int(os.environ.get("TRUSTNET_LLM_MAX_TOKENS", "280"))))
        max_latency_ms = max(500, int(os.environ.get("TRUSTNET_LLM_MAX_LATENCY_MS", "8000")))
        return cls(
            enabled=enabled,
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_seconds=timeout_s,
            max_tokens=max_tokens,
            max_latency_ms=max_latency_ms,
        )


@dataclass
class LLMResponse:
    """Normalized response from an LLM call or deterministic fallback."""

    ok: bool
    data: dict[str, Any] | None = None
    raw_text: str = ""
    provider: str = "none"
    model: str = ""
    latency_ms: float = 0.0
    usage: dict[str, int] = field(default_factory=dict)
    fallback_used: bool = False
    error: str | None = None


_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract and parse a JSON object from raw or markdown-fenced LLM text."""
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("Empty LLM response")
    match = _JSON_BLOCK_RE.search(stripped)
    candidate = match.group(1) if match else stripped
    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("No JSON object found in LLM response")
        candidate = candidate[start : end + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Parsed LLM JSON root must be an object")
    return parsed


def validate_json_schema(payload: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Validate a parsed JSON dict against a lightweight JSON-schema subset.

    Supports ``required``, ``properties`` (``type``, ``enum``, ``items``).
    Returns a list of validation error strings (empty if valid).
    """
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["Payload must be a JSON object"]
    for req_key in schema.get("required", []):
        if req_key not in payload:
            errors.append(f"Missing required field '{req_key}'")
    props: dict[str, Any] = schema.get("properties", {})
    type_map: dict[str, tuple[type, ...]] = {
        "string": (str,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
        "array": (list,),
        "object": (dict,),
    }
    for key, spec in props.items():
        if key not in payload:
            continue
        val = payload[key]
        expected_type = spec.get("type")
        if expected_type and expected_type in type_map:
            if expected_type == "integer" and isinstance(val, bool):
                errors.append(f"Field '{key}' must be integer, got bool")
                continue
            if expected_type == "number" and isinstance(val, bool):
                errors.append(f"Field '{key}' must be number, got bool")
                continue
            if not isinstance(val, type_map[expected_type]):
                errors.append(f"Field '{key}' must be {expected_type}")
                continue
        if "enum" in spec and val not in spec["enum"]:
            errors.append(f"Field '{key}' must be one of {spec['enum']}")
    return errors


TransportCallable = Callable[[LLMConfig, str, str], tuple[str, dict[str, int]]]


class LLMClient:
    """Provider-agnostic advisory LLM client with strict budgets and fallback."""

    def __init__(
        self,
        config: LLMConfig | None = None,
        *,
        transport: TransportCallable | None = None,
    ):
        self.config = config or LLMConfig.from_env()
        self._transport = transport

    @classmethod
    def for_copilot(cls, *, transport: TransportCallable | None = None) -> "LLMClient":
        """Create an LLMClient configured for Copilot (Ollama llama3.1:8b by default)."""
        return cls(config=LLMConfig.for_copilot(), transport=transport)

    def is_available(self) -> bool:
        if not self.config.enabled or self.config.provider == "none":
            return False
        if self._transport is not None:
            return True
        if self.config.provider == "ollama":
            return bool(self.config.model)
        return bool(self.config.api_key and self.config.model)

    def _call_provider(self, system_prompt: str, user_prompt: str) -> tuple[str, dict[str, int]]:
        if self._transport is not None:
            return self._transport(self.config, system_prompt, user_prompt)

        provider = self.config.provider
        timeout = self.config.timeout_seconds

        if provider == "openai":
            url = (self.config.base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
            headers = {
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json",
            }
            body = {
                "model": self.config.model,
                "temperature": self.config.temperature,
                "max_tokens": self.config.max_tokens,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, headers=headers, json=body)
                resp.raise_for_status()
                data = resp.json()
            text = data["choices"][0]["message"]["content"]
            usage = data.get("usage") or {}
            return text, {
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
            }

        if provider == "anthropic":
            url = (self.config.base_url or "https://api.anthropic.com/v1").rstrip("/") + "/messages"
            headers = {
                "x-api-key": self.config.api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            }
            body = {
                "model": self.config.model,
                "max_tokens": self.config.max_tokens,
                "temperature": self.config.temperature,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, headers=headers, json=body)
                resp.raise_for_status()
                data = resp.json()
            blocks = data.get("content") or []
            text = "".join(str(b.get("text", "")) for b in blocks if b.get("type") == "text")
            usage = data.get("usage") or {}
            return text, {
                "prompt_tokens": int(usage.get("input_tokens", 0)),
                "completion_tokens": int(usage.get("output_tokens", 0)),
            }

        if provider == "gemini":
            base = (self.config.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
            url = f"{base}/models/{self.config.model}:generateContent?key={self.config.api_key}"
            body = {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "temperature": self.config.temperature,
                    "maxOutputTokens": self.config.max_tokens,
                    "responseMimeType": "application/json",
                },
            }
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, json=body)
                resp.raise_for_status()
                data = resp.json()
            candidates = data.get("candidates") or []
            parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
            text = "".join(str(p.get("text", "")) for p in parts)
            meta = data.get("usageMetadata") or {}
            return text, {
                "prompt_tokens": int(meta.get("promptTokenCount", 0)),
                "completion_tokens": int(meta.get("candidatesTokenCount", 0)),
            }

        if provider == "ollama":
            url = (self.config.base_url or "http://127.0.0.1:11434").rstrip("/") + "/api/chat"
            body = {
                "model": self.config.model,
                "stream": False,
                "keep_alive": "10m",
                "format": "json",
                "options": {
                    "temperature": self.config.temperature,
                    "num_predict": self.config.max_tokens,
                },
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, json=body)
                resp.raise_for_status()
                data = resp.json()
            text = str((data.get("message") or {}).get("content") or "")
            return text, {
                "prompt_tokens": int(data.get("prompt_eval_count", 0)),
                "completion_tokens": int(data.get("eval_count", 0)),
            }

        raise ValueError(f"Unsupported LLM provider: {provider}")

    def generate_json(
        self,
        user_prompt: str,
        schema: dict[str, Any],
        *,
        system_prompt: str = "You are a read-only cybersecurity analysis assistant. Respond with valid JSON only.",
        fallback_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> LLMResponse:
        """Invoke the configured LLM and validate structured JSON output.

        Always falls back gracefully to ``fallback_fn()`` when the LLM is
        disabled, unconfigured, times out, fails, or returns invalid JSON.
        """
        started = time.perf_counter()
        if not self.is_available():
            data = fallback_fn() if fallback_fn else None
            return LLMResponse(
                ok=bool(data is not None),
                data=data,
                provider=self.config.provider,
                model=self.config.model,
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
                fallback_used=True,
                error="LLM disabled or provider unavailable",
            )

        try:
            raw_text, usage = self._call_provider(system_prompt, user_prompt)
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            if elapsed_ms > self.config.max_latency_ms:
                raise TimeoutError(f"LLM latency budget exceeded ({elapsed_ms}ms > {self.config.max_latency_ms}ms)")
            parsed = extract_json_object(raw_text)
            errors = validate_json_schema(parsed, schema)
            if errors:
                raise ValueError("; ".join(errors))
            return LLMResponse(
                ok=True,
                data=parsed,
                raw_text=raw_text,
                provider=self.config.provider,
                model=self.config.model,
                latency_ms=elapsed_ms,
                usage=usage,
                fallback_used=False,
            )
        except Exception as exc:  # noqa: BLE001 - advisory LLM failures must never break security flow
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            data = fallback_fn() if fallback_fn else None
            return LLMResponse(
                ok=False,
                data=data,
                provider=self.config.provider,
                model=self.config.model,
                latency_ms=elapsed_ms,
                fallback_used=True,
                error=f"{type(exc).__name__}: {exc}",
            )
