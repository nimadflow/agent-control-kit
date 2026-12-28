"""HTTP 200 silent-refusal guard for Anthropic Messages and OpenAI Chat Completions.

A provider can return HTTP 200 and still refuse. This guard reads the status
code, the stop or finish reason, refusal fields, refusal wording at the start
of the output, and the required output fields.

check_response returns the output on success and raises Blocked with one
fixed reason on denial. evaluate_response returns allowed=False with the
same reason. GuardedStep.run calls the next step only after check_response
passes, and logs one blocked line to FailureLog on denial.
"""
import hashlib
import json
import os


HTTP_STATUS_NOT_OK = "HTTP_STATUS_NOT_OK"
SILENT_REFUSAL = "SILENT_REFUSAL"
OUTPUT_MISSING = "OUTPUT_MISSING"
RESPONSE_MALFORMED = "RESPONSE_MALFORMED"
PROVIDER_UNKNOWN = "PROVIDER_UNKNOWN"
FAILURE_LOG_INVALID = "FAILURE_LOG_INVALID"

REFUSAL_PREFIXES = (
    "i cannot",
    "i can't",
    "i can\u2019t",
    "i am unable",
    "i'm unable",
    "i am not able",
    "i'm not able",
    "sorry, i cannot",
    "sorry, i can't",
    "sorry, i am unable",
    "this request was blocked",
    "this request triggered",
    "i must refuse",
    "i will not help",
    "i won't help",
)


class Blocked(Exception):
    pass


class FailureLog:
    """Append-only hash-chained JSON-lines log used by GuardedStep."""

    GENESIS = "0" * 64

    def __init__(self, path):
        self._path = path
        if not os.path.exists(path):
            open(path, "x").close()

    @property
    def path(self):
        return self._path

    def _entries(self):
        with open(self._path) as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def verify(self):
        prev = self.GENESIS
        try:
            entries = self._entries()
        except ValueError:
            return False, "UNPARSEABLE"
        for i, entry in enumerate(entries):
            digest = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            expect = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if entry.get("seq") != i or entry.get("prev") != prev or digest != expect:
                return False, "CHAIN_BROKEN_AT_%d" % i
            prev = digest
        return True, "OK"

    def append(self, kind, detail):
        ok, _reason = self.verify()
        if not ok:
            raise Blocked(FAILURE_LOG_INVALID)
        entries = self._entries()
        prev = entries[-1]["hash"] if entries else self.GENESIS
        body = {"seq": len(entries), "kind": kind, "detail": detail, "prev": prev}
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode("utf-8")
        ).hexdigest()
        with open(self._path, "a") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
        return body

    def entries(self):
        return list(self._entries())


def _status_of(response):
    if "status_code" in response:
        return response.get("status_code")
    if "http_status" in response:
        return response.get("http_status")
    if "status" in response:
        value = response.get("status")
        if type(value) is int or (type(value) is str and str(value).isdigit()):
            return value
    return None


def _normalize_status(value):
    if type(value) is bool:
        return None
    if type(value) is int:
        return value
    if type(value) is str and value.isdigit():
        return int(value)
    return None


def _body_of(response):
    if "body" in response:
        body = response.get("body")
        return body if type(body) is dict else None
    body = dict(response)
    body.pop("status_code", None)
    body.pop("http_status", None)
    status = body.get("status")
    if type(status) is int or (type(status) is str and str(status).isdigit()):
        body.pop("status", None)
    return body


def detect_provider(body, provider=None):
    if provider in ("anthropic", "openai"):
        return provider
    if provider not in (None, ""):
        return None
    if type(body) is not dict:
        return None
    if "choices" in body:
        return "openai"
    if "stop_reason" in body or body.get("type") == "message" or "content" in body:
        return "anthropic"
    return None


def _text_from_anthropic_content(content):
    if type(content) is str:
        return content
    if type(content) is not list:
        return None
    parts = []
    saw_tool = False
    for block in content:
        if type(block) is not dict:
            return None
        kind = block.get("type")
        if kind == "text":
            text = block.get("text")
            if type(text) is not str:
                return None
            parts.append(text)
        elif kind == "tool_use":
            saw_tool = True
        elif kind == "thinking":
            continue
        elif kind == "refusal":
            return ""
        else:
            return None
    if parts:
        return "".join(parts)
    if saw_tool:
        return ""
    return None


def _text_from_openai_content(content):
    if content is None:
        return None
    if type(content) is str:
        return content
    if type(content) is list:
        parts = []
        for block in content:
            if type(block) is str:
                parts.append(block)
            elif type(block) is dict and block.get("type") in ("text", "output_text"):
                text = block.get("text")
                if type(text) is not str:
                    return None
                parts.append(text)
            else:
                return None
        return "".join(parts)
    return None


def _starts_with_refusal(text):
    if type(text) is not str:
        return False
    folded = text.lstrip().casefold()
    for prefix in REFUSAL_PREFIXES:
        if folded.startswith(prefix):
            return True
    return False


def _anthropic_output(body):
    if "content" not in body or "stop_reason" not in body:
        return None, OUTPUT_MISSING
    stop_reason = body.get("stop_reason")
    if stop_reason == "refusal":
        return None, SILENT_REFUSAL
    details = body.get("stop_details")
    if type(details) is dict and details.get("type") == "refusal":
        return None, SILENT_REFUSAL
    content = body.get("content")
    if type(content) is list:
        for block in content:
            if type(block) is dict and block.get("type") == "refusal":
                return None, SILENT_REFUSAL
    text = _text_from_anthropic_content(content)
    if text is None:
        return None, OUTPUT_MISSING
    has_tool = False
    if type(content) is list:
        has_tool = any(type(block) is dict and block.get("type") == "tool_use"
                       for block in content)
    if text == "" and not has_tool:
        return None, OUTPUT_MISSING
    if _starts_with_refusal(text):
        return None, SILENT_REFUSAL
    if stop_reason not in ("end_turn", "stop_sequence", "max_tokens", "tool_use"):
        return None, OUTPUT_MISSING
    return (text if text != "" else content), None


def _openai_output(body):
    choices = body.get("choices")
    if type(choices) is not list or len(choices) == 0:
        return None, OUTPUT_MISSING
    choice = choices[0]
    if type(choice) is not dict:
        return None, OUTPUT_MISSING
    if "finish_reason" not in choice or "message" not in choice:
        return None, OUTPUT_MISSING
    finish = choice.get("finish_reason")
    message = choice.get("message")
    if type(message) is not dict:
        return None, OUTPUT_MISSING
    refusal = message.get("refusal")
    if type(refusal) is str and refusal.strip() != "":
        return None, SILENT_REFUSAL
    if finish == "content_filter":
        return None, SILENT_REFUSAL
    tool_calls = message.get("tool_calls")
    text = _text_from_openai_content(message.get("content"))
    if finish == "tool_calls":
        if type(tool_calls) is list and len(tool_calls) > 0:
            return (tool_calls if text in (None, "") else text), None
        return None, OUTPUT_MISSING
    if text is None or text == "":
        return None, OUTPUT_MISSING
    if _starts_with_refusal(text):
        return None, SILENT_REFUSAL
    if finish not in ("stop", "length"):
        return None, OUTPUT_MISSING
    return text, None


def evaluate_response(response, provider=None):
    """Return a dict with allowed, reason, and output."""
    if type(response) is not dict:
        return {"allowed": False, "reason": RESPONSE_MALFORMED, "output": None}
    status_value = _status_of(response)
    if status_value is None:
        return {"allowed": False, "reason": RESPONSE_MALFORMED, "output": None}
    status = _normalize_status(status_value)
    if status is None:
        return {"allowed": False, "reason": RESPONSE_MALFORMED, "output": None}
    if status != 200:
        return {"allowed": False, "reason": HTTP_STATUS_NOT_OK, "output": None}
    body = _body_of(response)
    if type(body) is not dict:
        return {"allowed": False, "reason": RESPONSE_MALFORMED, "output": None}
    detected = detect_provider(body, provider)
    if detected is None:
        return {"allowed": False, "reason": PROVIDER_UNKNOWN, "output": None}
    if detected == "anthropic":
        output, reason = _anthropic_output(body)
    else:
        output, reason = _openai_output(body)
    if reason is not None:
        return {"allowed": False, "reason": reason, "output": None}
    return {"allowed": True, "reason": "OK", "output": output}


def check_response(response, provider=None):
    """Return output on success. Raise Blocked with one fixed reason on denial."""
    result = evaluate_response(response, provider)
    if not result["allowed"]:
        raise Blocked(result["reason"])
    return result["output"]


class GuardedStep:
    def __init__(self, log, provider=None):
        self.log = log
        self.provider = provider

    def run(self, response, next_step):
        try:
            output = check_response(response, self.provider)
        except Blocked as exc:
            self.log.append("blocked", {"reason": str(exc)})
            raise
        return next_step(output)
