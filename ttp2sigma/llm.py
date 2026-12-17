"""LLM clients: Ollama (local), record/replay cache, and a fake client for demos/tests."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol


class LLMError(RuntimeError):
    pass


class LLM(Protocol):
    name: str

    def complete_json(self, *, stage: str, key: str, system: str, prompt: str, schema: dict) -> dict: ...


class OllamaLLM:
    """Calls Ollama's /api/chat with a JSON schema (structured outputs, Ollama >= 0.5).

    The schema is enforced during decoding, so the model cannot emit a field name
    or modifier that is not in the allowlist. Temperature 0 + fixed seed for
    reproducible runs.
    """

    def __init__(self, url: str = "http://localhost:11434", model: str = "mistral",
                 temperature: float = 0.0, num_ctx: int = 8192, timeout: int = 600, seed: int = 42):
        self.url = url.rstrip("/")
        self.model = model
        self.name = f"ollama:{model}"
        self.options = {"temperature": temperature, "num_ctx": num_ctx, "seed": seed}
        self.timeout = timeout

    def _post(self, path: str, payload: dict) -> dict:
        req = urllib.request.Request(
            self.url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.load(resp)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:300]
            if e.code == 404:
                raise LLMError(f"modèle introuvable dans Ollama : lance « ollama pull {self.model} » ({body})") from e
            raise LLMError(f"Ollama a répondu HTTP {e.code} : {body}") from e
        except urllib.error.URLError as e:
            raise LLMError(f"Ollama injoignable sur {self.url} ({e.reason}). Lance « ollama serve ».") from e

    def check(self) -> None:
        req = urllib.request.Request(self.url + "/api/tags")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
                tags = json.load(resp)
        except urllib.error.URLError as e:
            raise LLMError(f"Ollama injoignable sur {self.url} ({e.reason}). Lance « ollama serve ».") from e
        names = {m.get("name", "") for m in tags.get("models", [])}
        if not any(n == self.model or n.split(":")[0] == self.model for n in names):
            raise LLMError(f"modèle « {self.model} » absent. Lance « ollama pull {self.model} ».")

    def complete_json(self, *, stage: str, key: str, system: str, prompt: str, schema: dict) -> dict:
        data = self._post("/api/chat", {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            "format": schema,
            "stream": False,
            "options": self.options,
        })
        content = data.get("message", {}).get("content", "")
        try:
            return json.loads(content)
        except json.JSONDecodeError as e:
            raise LLMError(f"[{stage}/{key}] réponse non JSON : {content[:200]!r}") from e


class CachedLLM:
    """Record every response to disk; with ``replay_only`` never call the model.

    Useful for interviews/demos: record a session on the PC with Ollama, replay it
    anywhere (no GPU, no network) with identical output.
    """

    def __init__(self, inner: LLM | None, cache_dir: str | Path, replay_only: bool = False, model_tag: str = ""):
        if inner is None and not replay_only:
            raise ValueError("inner LLM required unless replay_only")
        self.inner = inner
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.replay_only = replay_only
        self.model_tag = model_tag or (inner.name if inner else "")
        self.name = f"cache({self.model_tag})" + (" replay" if replay_only else "")

    def _path(self, system: str, prompt: str, schema: dict) -> Path:
        h = hashlib.sha256(
            json.dumps([self.model_tag, system, prompt, schema], sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()[:24]
        return self.dir / f"{h}.json"

    def complete_json(self, *, stage: str, key: str, system: str, prompt: str, schema: dict) -> dict:
        p = self._path(system, prompt, schema)
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))["response"]
        if self.replay_only:
            raise LLMError(
                f"[{stage}/{key}] aucune réponse enregistrée pour ce prompt dans {self.dir} "
                "(texte, prompts ou modèle différents de l'enregistrement ?)"
            )
        assert self.inner is not None
        resp = self.inner.complete_json(stage=stage, key=key, system=system, prompt=prompt, schema=schema)
        p.write_text(json.dumps({"stage": stage, "key": key, "response": resp}, ensure_ascii=False, indent=1),
                     encoding="utf-8")
        return resp


class FakeLLM:
    """Scripted responses: ``{stage: {key: [resp1, resp2, ...]}}``.

    Successive calls for the same (stage, key) consume the list; the last
    response is repeated. Used by the demo and the test-suite.
    """

    def __init__(self, responses: dict):
        self.responses = responses
        self.name = "fake"
        self.calls: list[tuple[str, str]] = []
        self._idx: dict[tuple[str, str], int] = {}

    @classmethod
    def from_file(cls, path: str | Path) -> FakeLLM:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def complete_json(self, *, stage: str, key: str, system: str, prompt: str, schema: dict) -> dict:
        self.calls.append((stage, key))
        by_key = self.responses.get(stage, {})
        seq = by_key.get(key) or by_key.get(key.split("#")[0])  # "T1059.001#2" -> "T1059.001"
        if not seq:
            raise LLMError(f"[fake] pas de réponse scriptée pour {stage}/{key}")
        i = self._idx.get((stage, key), 0)
        self._idx[(stage, key)] = i + 1
        return seq[min(i, len(seq) - 1)]
