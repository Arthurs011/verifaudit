"""OpenAI-compatible LLM client with usage tracking (pattern re-used and adapted)."""

from __future__ import annotations

import json
import time

import httpx

from ..config import get_settings


class LLMClient:
    def __init__(self, settings=None) -> None:
        self.settings = settings or get_settings()
        self.api_key = self.settings.llm_api_key
        self.base_url = self.settings.llm_base_url.rstrip("/")
        self.total_tokens = 0

    @property
    def is_configured(self) -> bool:
        return bool((self.api_key or "").strip())

    def complete(
        self,
        messages: list[dict],
        *,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        model: str | None = None,
        json_mode: bool = False,
    ) -> tuple[str, int]:
        """Return (text, prompt_and_completion_tokens)."""
        model = model or self.settings.llm_model
        payload: dict = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        last: Exception | None = None
        retry_after: float | None = None
        for attempt in range(5):
            try:
                resp = httpx.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=240.0,
                )
                if resp.status_code == 429:
                    # Respect provider rate-limit headers / exponential backoff.
                    retry_after = resp.headers.get("Retry-After")
                    raise httpx.HTTPStatusError(
                        "429 rate limited", request=resp.request, response=resp
                    )
                if 400 <= resp.status_code < 500:
                    resp.raise_for_status()
                resp.raise_for_status()
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                usage = data.get("usage", {})
                total = usage.get("total_tokens", 0) or (
                    usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)
                )
                self.total_tokens += int(total)
                return content, int(total)
            except httpx.HTTPStatusError as exc:
                if exc.response is not None and 400 <= exc.response.status_code < 500 and exc.response.status_code != 429:
                    raise RuntimeError(f"LLM client error ({exc.response.status_code}): {exc}") from exc
                last = exc
                wait = float(retry_after or 0) if retry_after else 2.0 * (attempt + 1)
                time.sleep(max(wait, 2.0 * (attempt + 1)))
            except (httpx.HTTPError, KeyError) as exc:
                last = exc
                wait = float(retry_after or 0) if retry_after else 2.0 * (attempt + 1)
                time.sleep(max(wait, 2.0 * (attempt + 1)))
        raise RuntimeError(f"LLM call failed after retries: {last}")

    def chat(self, system: str, user: str, **kwargs) -> tuple[str, int]:
        return self.complete(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            **kwargs,
        )

    @staticmethod
    def parse_json(content: str) -> dict:
        try:
            start = content.find("{")
            end = content.rfind("}")
            if start != -1 and end != -1 and end > start:
                return json.loads(content[start : end + 1])
            return json.loads(content)
        except json.JSONDecodeError:
            return {}