"""Ollama backend — self-hosted open-weight models via the native Ollama API."""
from __future__ import annotations

import json
from collections.abc import Iterator

import httpx

from .provider import Completion, LLMProvider, Message, Usage


class OllamaProvider(LLMProvider):
    """
    Talks to a local Ollama daemon (default http://127.0.0.1:11434).

    Pull a model first, e.g.::

        ollama pull llama3.1:70b
        ollama pull qwen2.5:72b
    """

    name = "ollama"
    DEFAULT_URL = "http://127.0.0.1:11434"

    def _payload(self, messages: list[Message], stream: bool) -> dict:
        return {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": stream,
            "options": {"temperature": self.temperature, "num_predict": self.max_tokens},
        }

    def _complete(self, messages: list[Message], **kw) -> Completion:
        with httpx.Client(timeout=self.timeout_s) as c:
            r = c.post(f"{self.base_url}/api/chat", json=self._payload(messages, False))
            r.raise_for_status()
            data = r.json()
        return Completion(
            text=data["message"]["content"],
            usage=Usage(
                prompt_tokens=data.get("prompt_eval_count", 0),
                completion_tokens=data.get("eval_count", 0),
            ),
        )

    def _stream(self, messages: list[Message], **kw) -> Iterator[str]:
        with httpx.Client(timeout=self.timeout_s) as c:
            with c.stream("POST", f"{self.base_url}/api/chat",
                          json=self._payload(messages, True)) as r:
                r.raise_for_status()
                for line in r.iter_lines():
                    if not line:
                        continue
                    chunk = json.loads(line)
                    piece = chunk.get("message", {}).get("content", "")
                    if piece:
                        yield piece
                    if chunk.get("done"):
                        break

    def health(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as c:
                tags = c.get(f"{self.base_url}/api/tags")
                tags.raise_for_status()
                names = {m["name"] for m in tags.json().get("models", [])}
            # match "qwen2.5:72b" against "qwen2.5:72b" or a bare family prefix
            return any(self.model.split(":")[0] in n for n in names)
        except Exception:
            return False
