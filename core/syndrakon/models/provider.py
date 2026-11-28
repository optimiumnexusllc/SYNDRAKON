"""
syndrakon.models.provider
==========================

Local-first LLM provider abstraction for SYNDRAKON.

Design goals
------------
* **Local by default.** The whole point of a self-hosted offensive platform is
  that reconnaissance data, hostnames, credentials and internal paths never
  leave the operator's perimeter. Every provider here talks to a model that
  runs on infrastructure the operator controls (Ollama or vLLM).
* **Provider-agnostic.** Agents call :meth:`LLMProvider.chat` / ``.stream`` and
  never care whether the backend is Ollama, vLLM or a fallback chain.
* **Observable.** Token accounting is tracked so the dashboard can show spend
  (which, for a local model, is 0 $ — but tokens/sec and totals still matter).
"""
from __future__ import annotations

import abc
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class Completion:
    text: str
    usage: Usage = field(default_factory=Usage)
    model: str = ""
    latency_s: float = 0.0


class LLMProvider(abc.ABC):
    """Base class every local backend implements."""

    name: str = "base"

    def __init__(self, model: str, base_url: str, *, temperature: float = 0.2,
                 timeout_s: float = 600.0, max_tokens: int = 2048) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.temperature = temperature
        self.timeout_s = timeout_s
        self.max_tokens = max_tokens
        self._usage = Usage()

    # --- interface ---------------------------------------------------------
    @abc.abstractmethod
    def _complete(self, messages: list[Message], **kw) -> Completion: ...

    @abc.abstractmethod
    def _stream(self, messages: list[Message], **kw) -> Iterator[str]: ...

    @abc.abstractmethod
    def health(self) -> bool:
        """Return True if the local endpoint is reachable and the model loaded."""

    # --- public API --------------------------------------------------------
    def chat(self, messages: Iterable[Message], **kw) -> Completion:
        t0 = time.perf_counter()
        out = self._complete(list(messages), **kw)
        out.latency_s = time.perf_counter() - t0
        out.model = self.model
        self._usage.prompt_tokens += out.usage.prompt_tokens
        self._usage.completion_tokens += out.usage.completion_tokens
        return out

    def stream(self, messages: Iterable[Message], **kw) -> Iterator[str]:
        yield from self._stream(list(messages), **kw)

    @property
    def total_usage(self) -> Usage:
        return self._usage


class FallbackProvider(LLMProvider):
    """
    Chain several local providers. The first healthy one wins; on transport
    failure the next is tried. Lets an operator run vLLM as primary and keep
    Ollama as a warm standby (exactly the dashboard's "Repli" row).
    """

    name = "fallback"

    def __init__(self, providers: list[LLMProvider]) -> None:
        if not providers:
            raise ValueError("FallbackProvider needs at least one provider")
        self.providers = providers
        first = providers[0]
        super().__init__(first.model, first.base_url,
                         temperature=first.temperature, max_tokens=first.max_tokens)

    def _active(self) -> LLMProvider:
        for p in self.providers:
            try:
                if p.health():
                    return p
            except Exception:
                continue
        # nothing healthy: return primary so the caller gets a real error
        return self.providers[0]

    def _complete(self, messages, **kw) -> Completion:
        last: Exception | None = None
        for p in self.providers:
            try:
                return p.chat(messages, **kw)
            except Exception as e:  # transport / timeout → next backend
                last = e
                continue
        raise RuntimeError(f"all local providers failed: {last}")

    def _stream(self, messages, **kw) -> Iterator[str]:
        yield from self._active().stream(messages, **kw)

    def health(self) -> bool:
        return any(self._safe_health(p) for p in self.providers)

    @staticmethod
    def _safe_health(p: LLMProvider) -> bool:
        try:
            return p.health()
        except Exception:
            return False


def build_provider(cfg: dict) -> LLMProvider:
    """
    Construct a provider (or fallback chain) from a config dict such as:

        provider: vllm                 # or "ollama"
        model:    Qwen2.5-72B-Instruct
        base_url: http://127.0.0.1:8000
        fallback:
          provider: ollama
          model:    llama3.1:70b
          base_url: http://127.0.0.1:11434
    """
    from .ollama import OllamaProvider
    from .vllm import VLLMProvider

    _DEFAULT_MODEL = {"ollama": "llama3.1:70b", "vllm": "local"}

    def one(c: dict) -> LLMProvider:
        kind = (c.get("provider") or "ollama").lower()
        klass = {"ollama": OllamaProvider, "vllm": VLLMProvider}.get(kind)
        if klass is None:
            raise ValueError(f"unknown local provider: {kind!r}")
        return klass(
            model=c.get("model") or _DEFAULT_MODEL[kind],
            base_url=c.get("base_url", klass.DEFAULT_URL),
            temperature=float(c.get("temperature", 0.2)),
            max_tokens=int(c.get("max_tokens", 2048)),
        )

    primary = one(cfg)
    if cfg.get("fallback"):
        return FallbackProvider([primary, one(cfg["fallback"])])
    return primary
