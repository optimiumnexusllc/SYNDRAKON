"""vLLM backend — self-hosted models via vLLM's OpenAI-compatible server."""
from __future__ import annotations

import json
from collections.abc import Iterator

import httpx

from .provider import Completion, LLMProvider, Message, Usage


class VLLMProvider(LLMProvider):
    """
    Talks to a local vLLM server exposing the OpenAI-compatible API, e.g.::

        python -m vllm.entrypoints.openai.api_server \\
            --model Qwen/Qwen2.5-72B-Instruct \\
            --host 127.0.0.1 --port 8000 \\
            --max-model-len 32768 --tensor-parallel-size 4

    ``base_url`` points at the server root; the ``/v1`` suffix is added here.
    An ``api_key`` is only needed if you launched vLLM with ``--api-key``.
    """

    name = "vllm"
    DEFAULT_URL = "http://127.0.0.1:8000"

    def __init__(self, *a, api_key: str = "EMPTY", **kw) -> None:
        super().__init__(*a, **kw)
        self.api_key = api_key

    @property
    def _v1(self) -> str:
        return f"{self.base_url}/v1"

    @property
    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.api_key}"}

    def _payload(self, messages: list[Message], stream: bool) -> dict:
        return {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": stream,
        }

    def _complete(self, messages: list[Message], **kw) -> Completion:
        with httpx.Client(timeout=self.timeout_s) as c:
            r = c.post(f"{self._v1}/chat/completions",
                       json=self._payload(messages, False), headers=self._headers)
            r.raise_for_status()
            data = r.json()
        u = data.get("usage", {})
        return Completion(
            text=data["choices"][0]["message"]["content"],
            usage=Usage(prompt_tokens=u.get("prompt_tokens", 0),
                        completion_tokens=u.get("completion_tokens", 0)),
        )

    def _stream(self, messages: list[Message], **kw) -> Iterator[str]:
        with httpx.Client(timeout=self.timeout_s) as c:
            with c.stream("POST", f"{self._v1}/chat/completions",
                          json=self._payload(messages, True), headers=self._headers) as r:
                r.raise_for_status()
                for line in r.iter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    body = line[len("data:"):].strip()
                    if body == "[DONE]":
                        break
                    delta = json.loads(body)["choices"][0].get("delta", {})
                    piece = delta.get("content", "")
                    if piece:
                        yield piece

    def health(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as c:
                r = c.get(f"{self._v1}/models", headers=self._headers)
                r.raise_for_status()
                ids = {m["id"] for m in r.json().get("data", [])}
            return self.model in ids or any(self.model in i for i in ids)
        except Exception:
            return False
