"""OllamaLLM against a fake Ollama HTTP server (no real model needed)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ttp2sigma.llm import LLMError, OllamaLLM
from ttp2sigma.prompts import extraction_schema


class _Handler(BaseHTTPRequestHandler):
    requests: list = []
    reply_content = json.dumps({"findings": []})

    def log_message(self, *args):  # silence
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/api/tags":
            self._send(200, {"models": [{"name": "mistral:latest"}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.requests.append(payload)
        if payload["model"] != "mistral":
            self._send(404, {"error": f"model '{payload['model']}' not found"})
        else:
            self._send(200, {"message": {"role": "assistant", "content": _Handler.reply_content}, "done": True})


@pytest.fixture
def server():
    _Handler.requests = []
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_request_shape_and_parsing(server):
    llm = OllamaLLM(server, "mistral", num_ctx=8192)
    llm.check()
    out = llm.complete_json(stage="extract", key="chunk-0", system="sys", prompt="txt", schema=extraction_schema())
    assert out == {"findings": []}
    req = _Handler.requests[-1]
    assert req["stream"] is False and req["format"]["required"] == ["findings"]
    assert req["options"]["num_ctx"] == 8192 and req["options"]["temperature"] == 0.0
    assert [m["role"] for m in req["messages"]] == ["system", "user"]


def test_missing_model_message(server):
    with pytest.raises(LLMError, match="ollama pull llama3"):
        OllamaLLM(server, "llama3").check()
    with pytest.raises(LLMError, match="ollama pull llama3"):
        OllamaLLM(server, "llama3").complete_json(stage="s", key="k", system="", prompt="", schema={})


def test_non_json_answer_is_an_error(server):
    _Handler.reply_content = "Voici les techniques : T1059"
    try:
        with pytest.raises(LLMError, match="non JSON"):
            OllamaLLM(server, "mistral").complete_json(stage="s", key="k", system="", prompt="", schema={})
    finally:
        _Handler.reply_content = json.dumps({"findings": []})


def test_unreachable_server():
    with pytest.raises(LLMError, match="injoignable"):
        OllamaLLM("http://127.0.0.1:9", "mistral", timeout=2).check()
