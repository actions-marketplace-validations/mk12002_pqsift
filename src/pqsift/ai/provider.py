"""Talks to the language model the user chose. The only network code in pqsift.

Two wire formats cover every provider: OpenAI's chat completions, which Gemini,
OpenRouter, Azure, Ollama and most others speak too, and Anthropic's messages.
Keys come from environment variables only, never from the scanned project.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from email.message import Message
from typing import IO, Any
from urllib.parse import urlsplit

from pqsift import __version__
from pqsift.core.text import printable

_TIMEOUT = 300
_MAX_REPLY = 5_000_000
_MAX_WAIT = 30
_LOCAL = ("localhost", "127.0.0.1", "::1")


class AiError(Exception):
    """Something the user can fix: a key, a model name, an address."""


@dataclass(frozen=True)
class _Known:
    base_url: str
    keys: tuple[str, ...]
    anthropic: bool = False


PROVIDERS: dict[str, _Known] = {
    "openai": _Known("https://api.openai.com/v1", ("OPENAI_API_KEY",)),
    "anthropic": _Known("https://api.anthropic.com/v1", ("ANTHROPIC_API_KEY",), anthropic=True),
    "gemini": _Known(
        "https://generativelanguage.googleapis.com/v1beta/openai",
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    "openrouter": _Known("https://openrouter.ai/api/v1", ("OPENROUTER_API_KEY",)),
    "azure": _Known("", ("AZURE_OPENAI_API_KEY",)),
    "ollama": _Known("http://localhost:11434/v1", ()),
    "custom": _Known("", ("PQSIFT_AI_KEY",)),
}


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str
    anthropic: bool
    key: str = field(repr=False)

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).netloc


def choose(name: str | None, base_url: str | None, env: Mapping[str, str]) -> Provider:
    """The provider to use, from options first and environment variables second."""
    name = name or env.get("PQSIFT_AI_PROVIDER") or _only_one_with_a_key(env)
    if name not in PROVIDERS:
        raise AiError(f"unknown provider '{name}'; choose one of {', '.join(PROVIDERS)}")
    known = PROVIDERS[name]
    url = base_url or env.get("PQSIFT_AI_BASE_URL") or known.base_url
    if name == "azure" and not url:
        endpoint = env.get("AZURE_OPENAI_ENDPOINT", "").rstrip("/")
        url = endpoint if not endpoint or endpoint.endswith("/v1") else endpoint + "/openai/v1"
    if not url:
        hint = " or set AZURE_OPENAI_ENDPOINT" if name == "azure" else ""
        raise AiError(f"'{name}' needs an address: use --base-url{hint}")
    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in _LOCAL):
        raise AiError("the address must start with https:// (http:// only on this computer)")
    names = (*known.keys, "PQSIFT_AI_KEY")
    key = next((env[n].strip() for n in names if env.get(n, "").strip()), "")
    if not key and known.keys and name != "custom":
        raise AiError(f"no key for '{name}': set the environment variable {known.keys[0]}")
    if not key.isprintable() or not key.isascii():
        raise AiError("the key contains characters that cannot be part of a key")
    return Provider(name, url.rstrip("/"), known.anthropic, key)


def _only_one_with_a_key(env: Mapping[str, str]) -> str:
    found = [n for n, known in PROVIDERS.items() if any(env.get(k) for k in known.keys)]
    if len(found) == 1:
        return found[0]
    if found:
        raise AiError(f"keys for {', '.join(found)} are set; choose one with --provider")
    raise AiError(f"choose a provider with --provider: {', '.join(PROVIDERS)}")


def models(provider: Provider) -> list[str]:
    """Names of the models this key can use."""
    data = _call(provider, "/models", None).get("data")
    if not isinstance(data, list):
        raise AiError("the provider did not return a list of models")
    return sorted({str(m["id"]) for m in data if isinstance(m, dict) and m.get("id")})


def ask(provider: Provider, model: str, instructions: str, question: str) -> str:
    """One question, one answer as text."""
    if provider.anthropic:
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": 16000,
            "system": instructions,
            "messages": [{"role": "user", "content": question}],
        }
        reply = _call(provider, "/messages", body)
        if reply.get("stop_reason") == "refusal":
            raise AiError("the model declined to answer; try another model")
        blocks = reply.get("content")
        texts = [
            b.get("text")
            for b in (blocks if isinstance(blocks, list) else [])
            if isinstance(b, dict) and b.get("type") == "text"
        ]
    else:
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": instructions},
                {"role": "user", "content": question},
            ],
        }
        reply = _call(provider, "/chat/completions", body)
        choices = reply.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        message = first.get("message") if isinstance(first, dict) else None
        texts = [message.get("content")] if isinstance(message, dict) else []
    text = "".join(t for t in texts if isinstance(t, str))
    if not text:
        raise AiError("the model returned no text")
    return text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key and the code to another address."""

    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
        headers: Message, newurl: str,
    ) -> None:  # fmt: skip
        return None


def _call(provider: Provider, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
    headers = {"Content-Type": "application/json", "User-Agent": f"pqsift/{__version__}"}
    if provider.anthropic:
        headers |= {"x-api-key": provider.key, "anthropic-version": "2023-06-01"}
    elif provider.key:
        headers["Authorization"] = f"Bearer {provider.key}"
    data = None if body is None else json.dumps(body).encode()
    # choose() allows only https, or http on this computer
    request = urllib.request.Request(provider.base_url + path, data, headers)
    opener = urllib.request.build_opener(_NoRedirect)
    for attempt in range(3):
        try:
            with opener.open(request, timeout=_TIMEOUT) as response:
                reply = json.loads(response.read(_MAX_REPLY))
        except urllib.error.HTTPError as exc:
            if attempt < 2 and (exc.code == 429 or exc.code >= 500):
                wait = exc.headers.get("retry-after") or ""
                time.sleep(min(int(wait) if wait.isdecimal() else 2 << attempt, _MAX_WAIT))
                continue
            raise AiError(
                f"{provider.host} answered {exc.code}: {_reason(provider, exc)}"
            ) from None
        except (OSError, ValueError) as exc:
            detail = printable(getattr(exc, "reason", exc))
            raise AiError(f"no usable answer from {provider.host}: {detail}") from None
        if isinstance(reply, dict):
            return reply
        break
    raise AiError(f"{provider.host} sent an answer pqsift does not understand")


def _reason(provider: Provider, exc: urllib.error.HTTPError) -> str:
    """The provider's own explanation, without the key it may repeat."""
    text = exc.read(20_000).decode("utf-8", "replace")
    try:
        error = json.loads(text)
        error = error[0] if isinstance(error, list) and error else error
        error = error.get("error", error) if isinstance(error, dict) else error
        text = str(error.get("message", error)) if isinstance(error, dict) else str(error)
    except ValueError:
        pass
    if provider.key:
        text = text.replace(provider.key, "[key]")
    return printable(text[:300]) or str(exc.reason)
