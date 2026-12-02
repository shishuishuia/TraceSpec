"""Provider wire contract, budget reservation, failure and credential regressions."""

from contextlib import contextmanager
from io import BytesIO
import json
from time import monotonic
import unittest
from urllib.error import HTTPError, URLError

from tracespec.agent.client import AgentError, JsonModelClient, ModelConfig, RunBudget, parse_json


ENV = {"OPENAI_BASE_URL": "https://api.example.invalid/v1", "OPENAI_API_KEY": "secret-key",
       "OPENAI_MODEL": '["glm-5.3", "hy4-flash"]'}


class ClientTests(unittest.TestCase):
    def test_injected_model_list_chooses_priced_model_and_compatible_effort(self):
        cfg = ModelConfig.from_env(ENV)
        self.assertEqual((cfg.model, cfg.reasoning_effort), ("hy4-flash", "low"))
        self.assertNotIn("secret-key", repr(cfg))
        cfg = ModelConfig.from_env({**ENV, "OPENAI_MODEL": '["glm-5.3-flash"]'})
        self.assertEqual(cfg.reasoning_effort, "low")

    def test_missing_price_and_invalid_injected_selection_rejected(self):
        for updates in ({"OPENAI_MODEL": '["deepseek-v4-pro"]'},
                        {"TRACESPEC_LLM_MODEL": "not-in-list"},
                        {"OPENAI_BASE_URL": "https://user:password@host/v1"},
                        {"TRACESPEC_LLM_TOKEN_FIELD": "arbitrary"}):
            with self.subTest(updates=updates), self.assertRaises(AgentError):
                ModelConfig.from_env({**ENV, **updates})

    def test_local_model_requires_prices_and_uses_alternative_key_variable(self):
        env = {**ENV, "TRACESPEC_LLM_PROFILE": "local", "OPENAI_MODEL": "local-model",
               "TRACESPEC_LLM_KEY_ENV": "MY_TASK_KEY", "MY_TASK_KEY": "local-secret"}
        with self.assertRaises(AgentError):
            ModelConfig.from_env(env)
        cfg = ModelConfig.from_env({**env, "TRACESPEC_LLM_INPUT_PRICE": "1", "TRACESPEC_LLM_OUTPUT_PRICE": "4"})
        self.assertEqual((cfg.model, cfg.api_key), ("local-model", "local-secret"))

    def test_wire_json_and_accounting(self):
        seen = []

        @contextmanager
        def opener(request, *, timeout):
            seen.append((request, timeout))
            yield BytesIO(json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": '{"ok":true}'}}],
                                     "usage": {"prompt_tokens": 10, "completion_tokens": 10}}).encode())

        budget = RunBudget()
        cfg = ModelConfig.from_env(ENV)
        client = JsonModelClient(cfg, budget, opener=opener)
        self.assertEqual(client.complete([{"role": "user", "content": "test"}]), {"ok": True})
        request, timeout = seen[0]
        payload = json.loads(request.data)
        self.assertEqual(payload["response_format"], {"type": "json_object"})
        self.assertIn("max_completion_tokens", payload)
        self.assertIn("reasoning_effort", payload)
        self.assertNotIn("thinking", payload)
        self.assertEqual(request.full_url, "https://api.example.invalid/v1/chat/completions")
        self.assertEqual(budget.calls, 1)
        self.assertAlmostEqual(budget.charged_cost, 10 * 2.5 / 1_000_000)

    def test_failures_reserve_cost_and_do_not_leak_response_body(self):
        for error in (URLError("secret-key"), HTTPError("secret-url", 401, "secret-key", {}, None), TimeoutError("key")):
            def opener(request, *, timeout):
                raise error
            budget = RunBudget()
            client = JsonModelClient(ModelConfig.from_env(ENV), budget, opener=opener)
            with self.subTest(error=type(error).__name__), self.assertRaises(AgentError) as caught:
                client.complete([{"role": "user", "content": "test"}])
            self.assertNotIn("secret", str(caught.exception))
            self.assertEqual(budget.calls, 1)
            self.assertGreater(budget.charged_cost, 0)

    def test_calls_cost_deadline_and_context_bounds_prevent_transport(self):
        def opener(*args, **kwargs):
            self.fail("transport must not be reached")
        budgets = [RunBudget(max_calls=0), RunBudget(max_cost=0),
                   RunBudget(max_seconds=1, started=monotonic() - 2)]
        for budget in budgets:
            with self.subTest(budget=budget), self.assertRaises(AgentError):
                JsonModelClient(ModelConfig.from_env(ENV), budget, opener=opener).complete([])
        with self.assertRaises(AgentError):
            JsonModelClient(ModelConfig.from_env(ENV), RunBudget(), opener=opener).complete(
                [{"role": "user", "content": "x" * 50_000}])

    def test_strict_json_and_incomplete_output(self):
        for body in ('{"x":1,"x":2}', '{"x":NaN}', '[]', '```json\n{}\n```'):
            with self.subTest(body=body), self.assertRaises(AgentError):
                parse_json(body)

        @contextmanager
        def opener(request, *, timeout):
            yield BytesIO(json.dumps({"choices": [{"finish_reason": "length", "message": {"content": "{}"}}]}).encode())
        with self.assertRaisesRegex(AgentError, "incomplete"):
            JsonModelClient(ModelConfig.from_env(ENV), RunBudget(), opener=opener).complete([])

    def test_provider_overrun_stops_future_calls(self):
        budget = RunBudget()
        cfg = ModelConfig.from_env(ENV)
        budget.reserve(.01)
        with self.assertRaisesRegex(AgentError, "exceeded"):
            budget.settle(.01, {"prompt_tokens": 10_000_000, "completion_tokens": 1}, cfg)
        self.assertEqual(budget.max_calls, budget.calls)


if __name__ == "__main__":
    unittest.main()
