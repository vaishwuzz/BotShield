"""One OpenAI-compatible chat() for every provider, with pacing, retries,
a backup model per role, and token/time logging.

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

from botshield.config import MAX_RETRIES, ProviderConfig, RoleConfig, get_fallback, get_role

log = logging.getLogger("botshield.llm")

Message = dict[str, str]  # {"role": "system" | "user" | "assistant", "content": "..."}

# A provider that is down or overloaded: worth a couple of tries, not many.
TRANSIENT_ERRORS = (APITimeoutError, APIConnectionError, InternalServerError)
MAX_TRANSIENT_RETRIES = 2
REQUEST_TIMEOUT_SECONDS = 30
MAX_BACKOFF_SECONDS = 60.0


class LLMError(Exception):
    """A model call failed after all retries (and the backup, if any)."""


@dataclass
class ChatResult:
    text: str
    role: str
    model: str  # the model that actually answered (may be the backup)
    prompt_tokens: int
    completion_tokens: int
    seconds: float
    retries: int
    used_fallback: bool = False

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
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    return _clients[provider.name]


# ---------- retries ----------

def _retry_after(error: Exception) -> float | None:
    """Seconds the server asked us to wait (Retry-After header), if it said."""
    response = getattr(error, "response", None)
    value = response.headers.get("retry-after") if response is not None else None
    try:
        return float(value) if value else None
    except ValueError:
        return None


def _backoff_seconds(attempt: int, error: Exception) -> float:
    """Exponential backoff with jitter; honour the server's Retry-After if sent."""
    asked = _retry_after(error)
    if asked is not None:
        return min(asked + 0.5, MAX_BACKOFF_SECONDS)
    return min(2**attempt + random.uniform(0, 1), MAX_BACKOFF_SECONDS)


def _call_once(cfg: RoleConfig, messages: list[Message], options: dict) -> tuple[object, float]:
    """One request, after waiting for a pacing slot. Returns (response, seconds)."""
    _wait_for_slot(cfg.model, cfg.provider.rpm)
    start = time.perf_counter()
    response = _client_for(cfg.provider).chat.completions.create(
        model=cfg.model, messages=messages, **options
    )
    return response, round(time.perf_counter() - start, 2)


def _call_with_retries(cfg: RoleConfig, messages: list[Message], options: dict) -> ChatResult:
    """Call one model, retrying 429s up to MAX_RETRIES and outages up to 2 times."""
    rate_limited = transient = 0
    while True:
        try:
            response, seconds = _call_once(cfg, messages, options)
        except RateLimitError as error:
            asked = _retry_after(error)
            if asked is not None and asked > MAX_BACKOFF_SECONDS:
                # e.g. daily quota used up: waiting won't help today
                raise LLMError(f"{cfg.model}: quota exhausted (retry after {asked:.0f}s)") from error
            if rate_limited >= MAX_RETRIES:
                raise LLMError(f"{cfg.model}: still rate limited after {rate_limited} retries") from error
            rate_limited += 1
            delay = _backoff_seconds(rate_limited - 1, error)
        except TRANSIENT_ERRORS as error:
            if transient >= MAX_TRANSIENT_RETRIES:
                raise LLMError(f"{cfg.model}: {type(error).__name__} after {transient} retries") from error
            transient += 1
            delay = _backoff_seconds(transient - 1, error)
        else:
            usage = response.usage
            return ChatResult(
                text=(response.choices[0].message.content or "").strip(),
                role=cfg.role,
                model=cfg.model,
                prompt_tokens=usage.prompt_tokens if usage else 0,
                completion_tokens=usage.completion_tokens if usage else 0,
                seconds=seconds,
                retries=rate_limited + transient,
            )
        log.warning("%s (%s): retry %d in %.1fs", cfg.role, cfg.model, rate_limited + transient, delay)
        time.sleep(delay)


# ---------- usage totals for a scan ----------

_usage: list[ChatResult] = []


def usage_summary() -> dict[str, float]:
    """Calls, tokens, model seconds and backup uses since the last reset_usage()."""
    return {
        "calls": len(_usage),
        "tokens": sum(r.total_tokens for r in _usage),
        "seconds": round(sum(r.seconds for r in _usage), 1),
        "fallbacks": sum(r.used_fallback for r in _usage),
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
    """Send `messages` to the model for `role`; use its backup if the main one fails."""
    options: dict = {"temperature": temperature, "max_tokens": max_tokens}
    if json_mode:
        options["response_format"] = {"type": "json_object"}

    main = get_role(role)
    try:
        result = _call_with_retries(main, messages, options)
    except LLMError as error:
        backup = get_fallback(role)
        if backup is None:
            raise
        log.warning("%s: %s; switching to backup %s", role, error, backup.model)
        result = _call_with_retries(backup, messages, options)
        result.used_fallback = True

    _usage.append(result)
    log.info(
        "%s (%s): %d+%d tokens, %.2fs, %d retries%s",
        role, result.model, result.prompt_tokens, result.completion_tokens,
        result.seconds, result.retries, ", BACKUP" if result.used_fallback else "",
    )
    return result
