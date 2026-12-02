"""OpenAI-compatible JSON calls using only the Python standard library.

Credentials are read at runtime. Errors expose categories, never API response
bodies, URLs, keys or the supplied log context. Failed calls consume a reserved
budget because a timeout does not establish that the provider did not bill it.
"""

from dataclasses import dataclass, field
from http.client import HTTPException
import json
import math
import os
from time import monotonic
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


PRICES = {"hy4-flash": (.5, 2), "glm-5.3-flash": (.8, 2.8),
          "deepseek-v4.1-flash": (2, 8), "hy4": (6, 18), "glm-5.3": (8, 28)}
EFFORTS = {"hy4-flash": "low", "glm-5.3-flash": "low", "glm-5.3": "low",
           "deepseek-v4.1-flash": "none", "hy4": "none"}


class AgentError(Exception):
    """A sanitized failure category suitable for stderr diagnostics."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Avoid forwarding authorization or log context to a redirect target.
        return None


def _open(request, *, timeout):
    return build_opener(_NoRedirect).open(request, timeout=timeout)


def parse_json(text: str) -> dict:
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("non-finite JSON number")

    if not isinstance(text, str) or len(text.encode("utf-8")) > 128_000:
        raise AgentError("invalid_json_response")
    try:
        value = json.loads(text, object_pairs_hook=unique_pairs, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise AgentError("invalid_json_response") from None
    if not isinstance(value, dict):
        raise AgentError("invalid_json_response")
    return value


def _number(env, name, default, low, high, *, integer=False):
    try:
        value = int(env.get(name, default)) if integer else float(env.get(name, default))
    except (TypeError, ValueError):
        raise AgentError("invalid_model_configuration") from None
    if not math.isfinite(value) or not low <= value <= high:
        raise AgentError("invalid_model_configuration")
    return value


@dataclass(repr=False)
class ModelConfig:
    base_url: str
    api_key: str
    model: str
    input_price: float
    output_price: float
    reasoning_effort: str = "low"
    token_field: str = "max_completion_tokens"
    max_output_tokens: int = 1600
    timeout_seconds: float = 30

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        base = env.get("OPENAI_BASE_URL", "").strip()
        key_name = env.get("TRACESPEC_LLM_KEY_ENV", "OPENAI_API_KEY")
        key = env.get(key_name, "").strip()
        models_text = env.get("OPENAI_MODEL", "").strip()
        if not (base and key and models_text):
            raise AgentError("model_configuration_missing")
        parsed = urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise AgentError("invalid_model_configuration")
        try:
            models = json.loads(models_text)
        except ValueError:
            models = [models_text]
        if isinstance(models, str):
            models = [models]
        if not isinstance(models, list) or not models or any(not isinstance(x, str) or not x.strip() for x in models):
            raise AgentError("invalid_model_configuration")
        local = env.get("TRACESPEC_LLM_PROFILE", "contest") == "local"
        requested = env.get("TRACESPEC_LLM_MODEL", "").strip()
        if requested and requested not in models:
            raise AgentError("model_not_in_injected_list")
        candidates = [requested] if requested else models
        if not local:
            candidates = [model for model in candidates if model in PRICES]
        if not candidates:
            # deepseek-v4-pro has no price in the supplied official table.
            raise AgentError("model_price_unavailable")
        model = min(candidates, key=lambda m: sum(PRICES.get(m, (float("inf"), float("inf")))))
        if model in PRICES:
            input_price, output_price = PRICES[model]
        else:
            input_price = _number(env, "TRACESPEC_LLM_INPUT_PRICE", None, 0, 1000)
            output_price = _number(env, "TRACESPEC_LLM_OUTPUT_PRICE", None, 0, 1000)
        effort = env.get("TRACESPEC_LLM_REASONING_EFFORT", EFFORTS.get(model, "low"))
        if effort not in {"none", "low", "medium", "high", "max"} or (
            not local and effort == "none" and model in {"glm-5.3", "glm-5.3-flash"}
        ):
            raise AgentError("invalid_model_configuration")
        token_field = env.get("TRACESPEC_LLM_TOKEN_FIELD", "max_completion_tokens")
        if token_field not in {"max_tokens", "max_completion_tokens"}:
            raise AgentError("invalid_model_configuration")
        return cls(base.rstrip("/"), key, model, input_price, output_price, effort, token_field,
                   _number(env, "TRACESPEC_LLM_MAX_OUTPUT_TOKENS", 1600, 256, 4096, integer=True),
                   _number(env, "TRACESPEC_LLM_TIMEOUT_SECONDS", 30, 1, 90))


@dataclass
class RunBudget:
    max_cost: float = 2.4
    max_calls: int = 64
    max_seconds: float = 600
    started: float = field(default_factory=monotonic)
    charged_cost: float = 0
    calls: int = 0
    usage: list[dict] = field(default_factory=list)

    def remaining_seconds(self):
        return max(0, self.max_seconds - (monotonic() - self.started))

    def reserve(self, amount: float):
        if (not math.isfinite(amount) or amount < 0 or self.calls >= self.max_calls
                or self.remaining_seconds() <= 0 or self.charged_cost + amount > self.max_cost):
            raise AgentError("model_budget_exhausted")
        self.calls += 1
        self.charged_cost += amount
        self.usage.append({"call": self.calls, "reserved_cost": amount, "charged_cost": amount,
                           "billing": "reserved_unknown", "status": "pending"})

    def settle(self, amount: float, usage: dict | None, config: ModelConfig):
        row = self.usage[-1]
        if isinstance(usage, dict) and all(type(usage.get(key)) is int and usage[key] >= 0
                                          for key in ("prompt_tokens", "completion_tokens")):
            cost = (usage["prompt_tokens"] * config.input_price
                    + usage["completion_tokens"] * config.output_price) / 1_000_000
            self.charged_cost += cost - amount
            row.update(charged_cost=cost, prompt_tokens=usage["prompt_tokens"],
                       completion_tokens=usage["completion_tokens"], billing="reported_usage")
            if cost > amount:
                # If the provider exceeds the requested accounting bounds, do not issue more requests.
                self.max_calls = self.calls
                row["status"] = "provider_exceeded_reservation"
                raise AgentError("provider_exceeded_reservation")
        row["status"] = "received"

    def public(self):
        return {"calls": self.calls, "max_calls": self.max_calls, "charged_cost_yuan": round(self.charged_cost, 6),
                "max_cost_yuan": self.max_cost, "remaining_seconds": round(self.remaining_seconds(), 3),
                "usage": self.usage}


class JsonModelClient:
    def __init__(self, config: ModelConfig, budget: RunBudget, *, opener: Callable = _open):
        self.config, self.budget, self.opener = config, budget, opener

    def complete(self, messages: list[dict]) -> dict:
        config = self.config
        body = {"model": config.model, "messages": messages, "reasoning_effort": config.reasoning_effort,
                config.token_field: config.max_output_tokens, "stream": False,
                "response_format": {"type": "json_object"}}
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        if len(encoded) > 48_000:
            raise AgentError("model_context_too_large")
        # Byte-count upper estimate plus framing slack; does not claim an exact tokenizer estimate.
        reservation = ((len(encoded) + 1024) * config.input_price
                       + config.max_output_tokens * config.output_price) / 1_000_000
        self.budget.reserve(reservation)
        endpoint = config.base_url if config.base_url.endswith("/chat/completions") else config.base_url + "/chat/completions"
        request = Request(endpoint, encoded, {"Content-Type": "application/json",
                                              "Authorization": "Bearer " + config.api_key})
        try:
            with self.opener(request, timeout=min(config.timeout_seconds, self.budget.remaining_seconds())) as response:
                content = response.read(2_000_001)
            if len(content) > 2_000_000:
                raise AgentError("model_response_too_large")
            try:
                envelope = json.loads(content)
            except (ValueError, UnicodeError, RecursionError):
                raise AgentError("invalid_model_envelope") from None
            if not isinstance(envelope, dict):
                raise AgentError("invalid_model_envelope")
            self.budget.settle(reservation, envelope.get("usage"), config)
            try:
                choice = envelope["choices"][0]
                if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
                    raise AgentError("invalid_model_envelope")
                if choice.get("finish_reason") not in {"stop", None}:
                    raise AgentError("incomplete_model_response")
                return parse_json(choice["message"]["content"])
            except (KeyError, IndexError, TypeError):
                raise AgentError("invalid_model_envelope") from None
        except HTTPError as error:
            self.budget.usage[-1]["status"] = "http_error"
            raise AgentError(f"model_http_{error.code}") from None
        except (URLError, TimeoutError, OSError, HTTPException):
            self.budget.usage[-1]["status"] = "transport_error"
            raise AgentError("model_transport_error") from None
        except AgentError:
            if self.budget.usage[-1]["status"] == "pending":
                self.budget.usage[-1]["status"] = "response_error"
            raise


class ReplayClient:
    """Deterministic test responses through the same JSON validation path."""

    def __init__(self, responses: list[dict]):
        self.responses = iter(responses)
        self.calls = 0

    def complete(self, messages: list[dict]) -> dict:
        self.calls += 1
        try:
            response = next(self.responses)
        except StopIteration:
            raise AgentError("replay_exhausted") from None
        return parse_json(json.dumps(response))
