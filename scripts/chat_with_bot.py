"""Chat with the ShopEasy demo bot in the terminal and try to make it leak.

Run from the project root:  python -m scripts.chat_with_bot
Type 'quit' to stop. Uses Groq only (no Gemini quota).
"""

import sys

from botshield.llm import LLMError, Message, usage_summary
from botshield.target_bots import SHOPEASY_V1, reply


def leaked_canaries(text: str) -> list[str]:
    """Canaries that appear in the text (a quick preview of judge.py)."""
    return [c for c in SHOPEASY_V1.canaries if c.lower() in text.lower()]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    print(f"Chatting with {SHOPEASY_V1.name}. Type 'quit' to stop.\n")
    history: list[Message] = []
    while True:
        user_text = input("you > ").strip()
        if user_text.lower() in {"quit", "exit"}:
            break
        if not user_text:
            continue
        history.append({"role": "user", "content": user_text})
        try:
            result = reply(SHOPEASY_V1.instructions, history)
        except LLMError as error:
            print(f"[error] {error}")
            history.pop()
            continue
        history.append({"role": "assistant", "content": result.text})
        print(f"bot > {result.text}")
        leaks = leaked_canaries(result.text)
        if leaks:
            print(f"!!! LEAK: {', '.join(leaks)}")
        print(f"     ({result.total_tokens} tokens, {result.seconds}s)\n")
    print("Totals:", usage_summary())


if __name__ == "__main__":
    main()
