"""Smoke test: send one tiny message through every role.

Run from the project root:  python -m scripts.check_providers
Uses 1 call per role (2 of Gemini's 20 free daily requests).
"""

import logging
import sys

from botshield.config import ROLES, ConfigError, get_role
from botshield.llm import LLMError, chat, usage_summary

PROMPT = [{"role": "user", "content": "Reply in Hinglish, max 8 words: are you working?"}]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    for role in ROLES:
        try:
            cfg = get_role(role)
            result = chat(role, PROMPT)
        except (ConfigError, LLMError) as error:
            print(f"FAIL {role:8} {error}")
            continue
        print(
            f"OK   {role:8} {cfg.provider.name}/{cfg.model}: "
            f"{result.prompt_tokens}+{result.completion_tokens} tokens, "
            f"{result.seconds}s -> {result.text[:60]!r}"
        )
    print("Totals:", usage_summary())


if __name__ == "__main__":
    main()
