"""LLM provider abstraction: Gemini primary + OpenAI-compatible alternative."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Protocol

import httpx

from app.core.config import Settings, get_settings
from app.core.exceptions import LLMProviderUnavailableError
from app.core.logging import get_logger

logger = get_logger(__name__)


class LLMProvider(Protocol):
    """Unified interface for chat completion and streaming across LLM backends."""

    model_name: str

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        """Return complete response text."""

    def stream(self, system_prompt: str, user_prompt: str) -> AsyncIterator[str]:
        """Yield response text deltas."""


class GeminiLLMProvider:
    """Primary LLM provider backed by the Google Gemini API (`google-genai`)."""

    def __init__(self, api_key: str, model_name: str = "gemini-3.5-flash-lite") -> None:
        self.api_key = api_key
        self.model_name = model_name

    def _require_client(self):
        if not self.api_key.strip():
            raise LLMProviderUnavailableError(
                "GEMINI_API_KEY is not configured. Set it in your environment "
                "to enable Gemini responses."
            )
        from google import genai

        return genai.Client(api_key=self.api_key)

    @staticmethod
    def _is_transient_error(exc: Exception) -> bool:
        msg = str(exc)
        return any(code in msg for code in ("503", "429", "UNAVAILABLE", "RESOURCE_EXHAUSTED"))

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        from google.genai import types

        client = self._require_client()
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                response = await client.aio.models.generate_content(
                    model=self.model_name,
                    contents=user_prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        temperature=0.2,
                    ),
                )
                return response.text or ""
            except Exception as exc:
                last_exc = exc
                if attempt < 2 and self._is_transient_error(exc):
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                logger.error("Gemini API error: %s", exc)
                raise LLMProviderUnavailableError("Gemini generation request failed.") from exc
        raise LLMProviderUnavailableError("Gemini generation request failed.") from last_exc

    async def stream(self, system_prompt: str, user_prompt: str) -> AsyncIterator[str]:
        from google.genai import types

        client = self._require_client()
        for attempt in range(3):
            yielded_any = False
            try:
                stream_resp = await client.aio.models.generate_content_stream(
                    model=self.model_name,
                    contents=user_prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        temperature=0.2,
                    ),
                )
                async for chunk in stream_resp:
                    if chunk.text:
                        yielded_any = True
                        yield chunk.text
                return
            except Exception as exc:
                if not yielded_any and attempt < 2 and self._is_transient_error(exc):
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                logger.error("Gemini streaming error: %s", exc)
                raise LLMProviderUnavailableError("Gemini streaming request failed.") from exc


class OpenAICompatibleLLMProvider:
    """Alternative LLM provider supporting OpenAI and OpenAI-compatible HTTP endpoints."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        model_name: str = "gpt-4o-mini",
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name

    def _headers(self) -> dict[str, str]:
        if not self.api_key.strip():
            raise LLMProviderUnavailableError(
                "OPENAI_API_KEY is not configured for OpenAI-compatible provider."
            )
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        headers = self._headers()
        payload = {
            "model": self.model_name,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
                return str(data["choices"][0]["message"]["content"])
        except Exception as exc:
            logger.error("OpenAI-compatible API error: %s", exc)
            raise LLMProviderUnavailableError("OpenAI-compatible generation failed.") from exc

    async def stream(self, system_prompt: str, user_prompt: str) -> AsyncIterator[str]:
        headers = self._headers()
        payload = {
            "model": self.model_name,
            "temperature": 0.2,
            "stream": True,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=90.0) as client:
                async with client.stream(
                    "POST",
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                ) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if not line.startswith("data: "):
                            continue
                        data_str = line[6:].strip()
                        if data_str == "[DONE]":
                            break
                        parsed = json.loads(data_str)
                        delta = parsed["choices"][0].get("delta", {}).get("content")
                        if delta:
                            yield delta
        except Exception as exc:
            logger.error("OpenAI-compatible streaming error: %s", exc)
            raise LLMProviderUnavailableError("OpenAI-compatible streaming failed.") from exc


def get_llm_provider(settings: Settings | None = None) -> LLMProvider:
    """Instantiate the configured LLMProvider from environment settings."""
    cfg = settings or get_settings()
    if cfg.LLM_PROVIDER == "openai_compatible":
        return OpenAICompatibleLLMProvider(
            api_key=cfg.OPENAI_API_KEY,
            base_url=cfg.OPENAI_BASE_URL,
            model_name=cfg.OPENAI_MODEL,
        )
    return GeminiLLMProvider(
        api_key=cfg.GEMINI_API_KEY,
        model_name=cfg.GEMINI_MODEL,
    )
