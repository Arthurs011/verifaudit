from app.agents.llm import LLMClient


def test_parse_json_extracts_object():
    content = 'Sure, here it is:\n{"is_vulnerable": true, "reason": "ok"}\n'
    assert LLMClient.parse_json(content) == {"is_vulnerable": True, "reason": "ok"}


def test_parse_json_direct():
    assert LLMClient.parse_json('{"a": 1}') == {"a": 1}


def test_parse_json_unparseable_returns_empty():
    assert LLMClient.parse_json("not json at all") == {}


def test_complete_success_and_token_tracking(monkeypatch):
    import httpx

    client = LLMClient()

    class FakeResp:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [{"message": {"content": "hello"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 7},
            }

    class FakePost:
        def __init__(self):
            self.calls = 0

        def __call__(self, *a, **k):
            self.calls += 1
            return FakeResp()

    fake = FakePost()
    monkeypatch.setattr(httpx, "post", fake)
    text, tokens = client.complete([{"role": "user", "content": "hi"}])
    assert text == "hello"
    assert tokens == 12
    assert client.total_tokens == 12
    assert fake.calls == 1


def test_chat_builds_message_list(monkeypatch):
    import httpx

    client = LLMClient()

    class FakeResp:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": f"<text>"}}], "usage": {"total_tokens": 3}}

    captured = {}

    def fake_post(url, headers=None, json=None, timeout=None):
        captured.update(json=json, headers=headers)
        return FakeResp()

    monkeypatch.setattr(httpx, "post", fake_post)
    text, _ = client.chat("sys", "user msg")
    assert text == "<text>"
    assert captured["json"]["messages"][0]["role"] == "system"
    assert captured["json"]["messages"][1]["content"] == "user msg"
    assert "Authorization" in captured["headers"]