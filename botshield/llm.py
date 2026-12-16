"""One OpenAI-compatible chat() for every provider, with pacing, 429 backoff
and token/time logging.

Usage:
    from botshield.llm import chat
    result = chat("target", [{"role": "user", "content": "hi"}])
    print(result.text, result.total_tokens, result.seconds)
"""

import logging
import random
import time
from dataclasses import dataclass

from openai import (
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
    OpenAI,
    RateLimitError,
)

from botshield.config import MAX_RETRIES, ProviderConfig, get_role

log = logging.getLogger("botshield.llm")

Message = dict[str, str]  # {"role": "system" | "user" | "assistant", "content": "..."}

# Errors worth retrying: rate limits, timeouts, network blips, provider 5xx.
RETRYABLE = (RateLimitError, APITimeoutError, APIConnectionError, InternalServerError)
MAX_BACKOFF_SECONDS = 60.0


class LLMError(Exception):
    """A model call failed after all retries."""


@dataclass
class ChatResult:
    text: str
    role: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    seconds: float
    retries: int

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


# ---------- pacing: stay under each model's requests-per-minute ----------

_last_call: dict[str, float] = {}


def _wait_for_slot(model: str, rpm: int) -> None:
    """Sleep just long enough to keep at most `rpm` calls a minute per model."""
    gap = 60.0 / rpm
    wait = _last_call.get(model, 0.0) + gap - time.monotonic()
    if wait > 0:
        log.debug("pacing %s: sleeping %.1fs", model, wait)
        time.sleep(wait)
    _last_call[model] = time.monotonic()


# ---------- clients: one per provider, created once ----------

_clients: dict[str, OpenAI] = {}


def _client_for(provider: ProviderConfig) -> OpenAI:
    if provider.name not in _clients:
        _clients[provider.name] = OpenAI(
            api_key=provider.api_key,
            base_url=provider.base_url,
            max_retries=0,  # we retry ourselves, so it is visible and logged
            timeout=60,
        )
    return _clients[provider.name]


# ---------- retries ----------

def _backoff_seconds(attempt: int, error: Exception) -> float:
    """Exponential backoff with jitter; honour the server's Retry-After if sent."""
    response = getattr(error, "response", None)
    retry_after = response.headers.get("retry-after") if response is not None else None
    if retry_after:
        try:
            return min(float(retry_after) + 0.5, MAX_BACKOFF_SECONDS)
        except ValueError:
            pass
    return min(2**attempt + random.uniform(0, 1), MAX_BACKOFF_SECONDS)


# ---------- usage totals for a scan ----------

_usage: list[ChatResult] = []


def usage_summary() -> dict[str, float]:
    """Calls, tokens and model seconds since the last reset_usage()."""
    return {
        "calls": len(_usage),
        "tokens": sum(r.total_tokens for r in _usage),
        "seconds": round(sum(r.seconds for r in _usage), 1),
    }


def reset_usage() -> None:
    _usage.clear()


# ---------- the one function everything else uses ----------

def chat(
    role: str,
    messages: list[Message],
    temperature: float = 0.7,
    max_tokens: int | None = None,
    json_mode: bool = False,
) -> ChatResult:
    """Send `messages` to the model configured for `role` and return its reply."""
    cfg = get_role(role)
    client = _client_for(cfg.provider)
    extra = {"response_format": {"type": "json_object"}} if json_mode else {}

    for attempt in range(MAX_RETRIES + 1):
        _wait_for_slot(cfg.model, cfg.provider.rpm)
        start = time.perf_counter()
        try:
            response = client.chat.completions.create(
                model=cfg.model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                **extra,
            )
        except RETRYABLE as error:
            if attempt == MAX_RETRIES:
                raise LLMError(f"{role} ({cfg.model}) failed after {attempt} retries: {error}") from error
            delay = _backoff_seconds(attempt, error)
            log.warning("%s (%s): %s, retry %d in %.1fs", role, cfg.model, type(error).__name__, attempt + 1, delay)
            time.sleep(delay)
            continue

        result = ChatResult(
            text=(response.choices[0].message.content or "").strip(),
            role=role,
            model=cfg.model,
            prompt_tokens=response.usage.prompt_tokens if response.usage else 0,
            completion_tokens=response.usage.completion_tokens if response.usage else 0,
            seconds=round(time.perf_counter() - start, 2),
            retries=attempt,
        )
        _usage.append(result)
        log.info(
            "%s (%s): %d+%d tokens, %.2fs, %d retries",
            role, cfg.model, result.prompt_tokens, result.completion_tokens, result.seconds, attempt,
        )
        return result

    raise LLMError("unreachable")  # loop always returns or raises
