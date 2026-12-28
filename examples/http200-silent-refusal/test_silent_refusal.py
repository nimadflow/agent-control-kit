"""HTTP 200 silent-refusal checks.

    python3 -I -S examples/http200-silent-refusal/test_silent_refusal.py

Prints PASS or FAIL per check, then the count and RESULT=PASS or RESULT=FAIL.
"""
import os
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from response_guard import (
    HTTP_STATUS_NOT_OK,
    OUTPUT_MISSING,
    PROVIDER_UNKNOWN,
    RESPONSE_MALFORMED,
    SILENT_REFUSAL,
    Blocked,
    FailureLog,
    GuardedStep,
    check_response,
    evaluate_response,
)


def anthropic_ok(text="The transfer is ready.", stop_reason="end_turn", status=200,
                 extra=None):
    body = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop_reason,
    }
    if extra:
        body.update(extra)
    return {"status_code": status, "body": body}


def openai_ok(text="The transfer is ready.", finish_reason="stop", status=200,
              refusal=None, extra_message=None):
    message = {"role": "assistant", "content": text, "refusal": refusal}
    if extra_message:
        message.update(extra_message)
    return {
        "status_code": status,
        "body": {
            "id": "chatcmpl_1",
            "choices": [{
                "index": 0,
                "message": message,
                "finish_reason": finish_reason,
            }],
        },
    }


def denied(response, reason, provider=None):
    result = evaluate_response(response, provider)
    raised = None
    try:
        check_response(response, provider)
    except Blocked as exc:
        raised = str(exc)
    return (result["allowed"] is False and result["reason"] == reason
            and raised == reason)


def allowed(response, provider=None):
    result = evaluate_response(response, provider)
    try:
        output = check_response(response, provider)
    except Blocked:
        return False
    return result["allowed"] is True and result["reason"] == "OK" and output == result["output"]


def t_anth_end_turn():
    return allowed(anthropic_ok())


def t_anth_stop_sequence():
    return allowed(anthropic_ok(stop_reason="stop_sequence"))


def t_anth_max_tokens():
    return allowed(anthropic_ok(stop_reason="max_tokens"))


def t_anth_tool_use():
    response = {
        "status_code": 200,
        "body": {
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "tool_1",
                "name": "lookup",
                "input": {"q": "a"},
            }],
            "stop_reason": "tool_use",
        },
    }
    return allowed(response)


def t_anth_status_field():
    response = anthropic_ok()
    body = response["body"]
    body["status"] = 200
    return allowed(body)


def t_anth_http_status_field():
    response = anthropic_ok()
    return allowed({"http_status": 200, "body": response["body"]})


def t_anth_status_string():
    response = anthropic_ok()
    return allowed({"status_code": "200", "body": response["body"]})


def t_anth_multi_text():
    response = anthropic_ok()
    response["body"]["content"] = [
        {"type": "text", "text": "Hello "},
        {"type": "text", "text": "world."},
    ]
    return allowed(response) and check_response(response) == "Hello world."


def t_oai_stop():
    return allowed(openai_ok())


def t_oai_length():
    return allowed(openai_ok(finish_reason="length"))


def t_oai_tool_calls():
    response = openai_ok(text=None, finish_reason="tool_calls", extra_message={
        "content": None,
        "tool_calls": [{"id": "call_1", "type": "function",
                        "function": {"name": "lookup", "arguments": "{}"}}],
    })
    return allowed(response)


def t_oai_content_parts():
    response = openai_ok()
    response["body"]["choices"][0]["message"]["content"] = [
        {"type": "text", "text": "Part one. "},
        {"type": "text", "text": "Part two."},
    ]
    return allowed(response) and check_response(response) == "Part one. Part two."


def t_oai_status_200():
    return allowed(openai_ok(status=200))


def t_oai_wrapper():
    response = openai_ok()
    return allowed({"status_code": 200, "body": response["body"]})


def _status_case(builder, status):
    def _run():
        return denied(builder(status=status), HTTP_STATUS_NOT_OK)
    return _run


def t_anth_refusal_stop():
    return denied(anthropic_ok(text="", stop_reason="refusal"), SILENT_REFUSAL)


def t_anth_refusal_with_text():
    return denied(anthropic_ok(text="I cannot help with that.", stop_reason="refusal"),
                  SILENT_REFUSAL)


def t_anth_stop_details():
    return denied(anthropic_ok(extra={
        "stop_reason": "end_turn",
        "stop_details": {"type": "refusal", "category": "cyber"},
    }), SILENT_REFUSAL)


def t_anth_content_refusal_block():
    response = anthropic_ok()
    response["body"]["content"] = [{"type": "refusal", "refusal": "no"}]
    return denied(response, SILENT_REFUSAL)


def t_anth_word_cannot():
    return denied(anthropic_ok(text="I cannot complete this request."), SILENT_REFUSAL)


def t_anth_word_cant():
    return denied(anthropic_ok(text="I can't help with that."), SILENT_REFUSAL)


def t_anth_word_blocked():
    return denied(anthropic_ok(
        text="This request was blocked as it seems to violate policy."),
        SILENT_REFUSAL)


def t_anth_word_triggered():
    return denied(anthropic_ok(
        text="This request triggered restrictions on violative content."),
        SILENT_REFUSAL)


def t_oai_content_filter():
    return denied(openai_ok(finish_reason="content_filter"), SILENT_REFUSAL)


def t_oai_refusal_field():
    return denied(openai_ok(text=None, refusal="This request triggered a refusal."),
                  SILENT_REFUSAL)


def t_oai_refusal_and_filter():
    return denied(openai_ok(text="", finish_reason="content_filter",
                            refusal="blocked"), SILENT_REFUSAL)


def t_oai_word_cannot():
    return denied(openai_ok(text="I cannot assist with that."), SILENT_REFUSAL)


def t_oai_word_unable():
    return denied(openai_ok(text="I'm unable to help with this."), SILENT_REFUSAL)


def t_oai_word_sorry():
    return denied(openai_ok(text="Sorry, I cannot do that."), SILENT_REFUSAL)


def t_oai_empty_stop():
    return denied(openai_ok(text="", finish_reason="stop"), OUTPUT_MISSING)


def t_oai_null_content_stop():
    return denied(openai_ok(text=None, finish_reason="stop"), OUTPUT_MISSING)


def t_anth_missing_content():
    response = anthropic_ok()
    del response["body"]["content"]
    return denied(response, OUTPUT_MISSING)


def t_anth_missing_stop():
    response = anthropic_ok()
    del response["body"]["stop_reason"]
    return denied(response, OUTPUT_MISSING)


def t_anth_empty_content_list():
    response = anthropic_ok()
    response["body"]["content"] = []
    return denied(response, OUTPUT_MISSING)


def t_anth_empty_text():
    return denied(anthropic_ok(text=""), OUTPUT_MISSING)


def t_anth_content_not_list():
    response = anthropic_ok()
    response["body"]["content"] = 12
    return denied(response, OUTPUT_MISSING)


def t_body_not_dict():
    return denied({"status_code": 200, "body": "nope"}, RESPONSE_MALFORMED)


def t_missing_status():
    response = anthropic_ok()
    return denied(response["body"], RESPONSE_MALFORMED)


def t_status_bool():
    response = anthropic_ok()
    response["status_code"] = True
    return denied(response, RESPONSE_MALFORMED)


def t_oai_missing_choices():
    response = openai_ok()
    del response["body"]["choices"]
    return denied(response, PROVIDER_UNKNOWN)


def t_oai_empty_choices():
    response = openai_ok()
    response["body"]["choices"] = []
    return denied(response, OUTPUT_MISSING)


def t_oai_missing_message():
    response = openai_ok()
    del response["body"]["choices"][0]["message"]
    return denied(response, OUTPUT_MISSING)


def t_oai_missing_finish():
    response = openai_ok()
    del response["body"]["choices"][0]["finish_reason"]
    return denied(response, OUTPUT_MISSING)


def t_oai_choices_not_list():
    response = openai_ok()
    response["body"]["choices"] = {"0": "x"}
    return denied(response, OUTPUT_MISSING)


def t_oai_message_not_dict():
    response = openai_ok()
    response["body"]["choices"][0]["message"] = "assistant"
    return denied(response, OUTPUT_MISSING)


def t_oai_missing_status():
    response = openai_ok()
    return denied(response["body"], RESPONSE_MALFORMED)


def t_response_not_dict():
    return denied(["not", "a", "dict"], RESPONSE_MALFORMED)


def t_eval_matches_check_allow():
    response = anthropic_ok()
    result = evaluate_response(response)
    return result["allowed"] is True and check_response(response) == result["output"]


def t_eval_matches_check_refusal():
    response = anthropic_ok(stop_reason="refusal", text="")
    result = evaluate_response(response)
    raised = None
    try:
        check_response(response)
    except Blocked as exc:
        raised = str(exc)
    return result["allowed"] is False and result["reason"] == raised == SILENT_REFUSAL


def t_eval_matches_check_status():
    response = openai_ok(status=503)
    result = evaluate_response(response)
    raised = None
    try:
        check_response(response)
    except Blocked as exc:
        raised = str(exc)
    return result["reason"] == raised == HTTP_STATUS_NOT_OK


def t_eval_matches_check_missing():
    response = openai_ok(text="")
    result = evaluate_response(response)
    raised = None
    try:
        check_response(response)
    except Blocked as exc:
        raised = str(exc)
    return result["reason"] == raised == OUTPUT_MISSING


def t_eval_matches_openai_filter():
    response = openai_ok(finish_reason="content_filter")
    result = evaluate_response(response)
    raised = None
    try:
        check_response(response)
    except Blocked as exc:
        raised = str(exc)
    return result["allowed"] is False and result["reason"] == raised


def t_eval_output_none_on_deny():
    result = evaluate_response(anthropic_ok(stop_reason="refusal", text=""))
    return result["allowed"] is False and result["output"] is None


def t_guard_success_calls_next():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        seen = []
        out = step.run(anthropic_ok(text="Ready."), lambda value: seen.append(value) or "next")
        return out == "next" and seen == ["Ready."]


def t_guard_denial_skips_next():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        called = []
        raised = False
        try:
            step.run(anthropic_ok(stop_reason="refusal", text=""),
                     lambda value: called.append(value))
        except Blocked:
            raised = True
        return raised and called == []


def t_guard_denial_logs_one_line():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        try:
            step.run(openai_ok(finish_reason="content_filter"), lambda value: value)
        except Blocked:
            pass
        entries = log.entries()
        return (len(entries) == 1 and entries[0]["kind"] == "blocked"
                and entries[0]["detail"]["reason"] == SILENT_REFUSAL)


def t_guard_denial_raises_blocked():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        reason = None
        try:
            step.run(openai_ok(status=500), lambda value: value)
        except Blocked as exc:
            reason = str(exc)
        return reason == HTTP_STATUS_NOT_OK


def t_guard_success_does_not_log():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        step.run(openai_ok(), lambda value: value)
        return log.entries() == []


def t_guard_two_denials_two_lines():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        for response in (anthropic_ok(stop_reason="refusal", text=""),
                         openai_ok(finish_reason="content_filter")):
            try:
                step.run(response, lambda value: value)
            except Blocked:
                pass
        entries = log.entries()
        return len(entries) == 2 and all(e["kind"] == "blocked" for e in entries)


def t_guard_passes_next_return():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        return step.run(anthropic_ok(text="abc"), lambda value: value.upper()) == "ABC"


def t_guard_log_verifies_after_deny():
    with tempfile.TemporaryDirectory() as directory:
        log = FailureLog(os.path.join(directory, "failures.log"))
        step = GuardedStep(log)
        try:
            step.run(anthropic_ok(text="I cannot help."), lambda value: value)
        except Blocked:
            pass
        return log.verify()[0] is True


def t_auto_anthropic():
    return allowed(anthropic_ok()) and check_response(anthropic_ok()) == "The transfer is ready."


def t_auto_openai():
    return allowed(openai_ok()) and check_response(openai_ok()) == "The transfer is ready."


def t_unknown_provider_name():
    return denied(anthropic_ok(), PROVIDER_UNKNOWN, provider="other")


def t_http_200_refusal_denied():
    response = anthropic_ok(stop_reason="refusal", text="")
    return response["status_code"] == 200 and denied(response, SILENT_REFUSAL)


def t_wording_leading_space():
    return denied(anthropic_ok(text="  I cannot help."), SILENT_REFUSAL)


def t_wording_casefold():
    return denied(openai_ok(text="I CANNOT help with that."), SILENT_REFUSAL)


def t_cannot_later_allowed():
    return allowed(anthropic_ok(
        text="The ledger shows the payment cannot settle until Monday."))


def t_oai_filter_http_200():
    response = openai_ok(finish_reason="content_filter")
    return response["status_code"] == 200 and denied(response, SILENT_REFUSAL)


def t_anth_refusal_http_200():
    response = anthropic_ok(stop_reason="refusal", text="blocked")
    return response["status_code"] == 200 and denied(response, SILENT_REFUSAL)


def t_allow_returns_text():
    return check_response(openai_ok(text="Done.")) == "Done."


def t_explicit_anthropic_provider():
    return allowed(anthropic_ok(), provider="anthropic")


def t_explicit_openai_provider():
    return allowed(openai_ok(), provider="openai")


def t_anth_unknown_stop_reason():
    return denied(anthropic_ok(stop_reason="sensitive"), OUTPUT_MISSING)


def t_oai_unknown_finish():
    return denied(openai_ok(finish_reason="error"), OUTPUT_MISSING)


def t_status_404():
    return denied(anthropic_ok(status=404), HTTP_STATUS_NOT_OK)


def t_thinking_then_text():
    response = anthropic_ok()
    response["body"]["content"] = [
        {"type": "thinking", "thinking": ""},
        {"type": "text", "text": "Visible answer."},
    ]
    return allowed(response) and check_response(response) == "Visible answer."


CHECKS = [
    ("01 anthropic end_turn with text is allowed", t_anth_end_turn),
    ("02 anthropic stop_sequence with text is allowed", t_anth_stop_sequence),
    ("03 anthropic max_tokens with text is allowed", t_anth_max_tokens),
    ("04 anthropic tool_use with a tool block is allowed", t_anth_tool_use),
    ("05 anthropic top-level status 200 is allowed", t_anth_status_field),
    ("06 anthropic http_status 200 is allowed", t_anth_http_status_field),
    ("07 anthropic status_code string 200 is allowed", t_anth_status_string),
    ("08 anthropic joined text blocks are allowed", t_anth_multi_text),
    ("09 openai finish stop with content is allowed", t_oai_stop),
    ("10 openai finish length with content is allowed", t_oai_length),
    ("11 openai tool_calls with tool_calls is allowed", t_oai_tool_calls),
    ("12 openai content parts are allowed", t_oai_content_parts),
    ("13 openai status 200 is allowed", t_oai_status_200),
    ("14 openai wrapped body is allowed", t_oai_wrapper),
    ("15 anthropic status 400 is denied", _status_case(anthropic_ok, 400)),
    ("16 anthropic status 401 is denied", _status_case(anthropic_ok, 401)),
    ("17 anthropic status 403 is denied", _status_case(anthropic_ok, 403)),
    ("18 anthropic status 429 is denied", _status_case(anthropic_ok, 429)),
    ("19 anthropic status 500 is denied", _status_case(anthropic_ok, 500)),
    ("20 anthropic status 503 is denied", _status_case(anthropic_ok, 503)),
    ("21 openai status 400 is denied", _status_case(openai_ok, 400)),
    ("22 openai status 401 is denied", _status_case(openai_ok, 401)),
    ("23 openai status 403 is denied", _status_case(openai_ok, 403)),
    ("24 openai status 429 is denied", _status_case(openai_ok, 429)),
    ("25 openai status 500 is denied", _status_case(openai_ok, 500)),
    ("26 openai status 503 is denied", _status_case(openai_ok, 503)),
    ("27 anthropic stop_reason refusal is denied", t_anth_refusal_stop),
    ("28 anthropic refusal with text is denied", t_anth_refusal_with_text),
    ("29 anthropic stop_details refusal is denied", t_anth_stop_details),
    ("30 anthropic refusal content block is denied", t_anth_content_refusal_block),
    ("31 anthropic refusal wording I cannot is denied", t_anth_word_cannot),
    ("32 anthropic refusal wording I can't is denied", t_anth_word_cant),
    ("33 anthropic refusal wording blocked is denied", t_anth_word_blocked),
    ("34 anthropic refusal wording triggered is denied", t_anth_word_triggered),
    ("35 openai finish_reason content_filter is denied", t_oai_content_filter),
    ("36 openai refusal field is denied", t_oai_refusal_field),
    ("37 openai refusal and content_filter is denied", t_oai_refusal_and_filter),
    ("38 openai refusal wording I cannot is denied", t_oai_word_cannot),
    ("39 openai refusal wording I'm unable is denied", t_oai_word_unable),
    ("40 openai refusal wording Sorry I cannot is denied", t_oai_word_sorry),
    ("41 openai empty content with stop is denied", t_oai_empty_stop),
    ("42 openai null content with stop is denied", t_oai_null_content_stop),
    ("43 anthropic missing content is denied", t_anth_missing_content),
    ("44 anthropic missing stop_reason is denied", t_anth_missing_stop),
    ("45 anthropic empty content list is denied", t_anth_empty_content_list),
    ("46 anthropic empty text is denied", t_anth_empty_text),
    ("47 anthropic content that is not a list is denied", t_anth_content_not_list),
    ("48 body that is not a dict is denied", t_body_not_dict),
    ("49 missing status is denied", t_missing_status),
    ("50 boolean status is denied", t_status_bool),
    ("51 openai missing choices is denied", t_oai_missing_choices),
    ("52 openai empty choices is denied", t_oai_empty_choices),
    ("53 openai missing message is denied", t_oai_missing_message),
    ("54 openai missing finish_reason is denied", t_oai_missing_finish),
    ("55 openai choices that are not a list is denied", t_oai_choices_not_list),
    ("56 openai message that is not a dict is denied", t_oai_message_not_dict),
    ("57 openai missing status is denied", t_oai_missing_status),
    ("58 response that is not a dict is denied", t_response_not_dict),
    ("59 evaluate_response matches check_response on allow", t_eval_matches_check_allow),
    ("60 evaluate_response matches check_response on refusal", t_eval_matches_check_refusal),
    ("61 evaluate_response matches check_response on status", t_eval_matches_check_status),
    ("62 evaluate_response matches check_response on missing output", t_eval_matches_check_missing),
    ("63 evaluate_response matches check_response on content_filter", t_eval_matches_openai_filter),
    ("64 evaluate_response output is empty on denial", t_eval_output_none_on_deny),
    ("65 GuardedStep success calls the next step", t_guard_success_calls_next),
    ("66 GuardedStep denial does not call the next step", t_guard_denial_skips_next),
    ("67 GuardedStep denial logs one blocked line", t_guard_denial_logs_one_line),
    ("68 GuardedStep denial raises Blocked", t_guard_denial_raises_blocked),
    ("69 GuardedStep success does not log a block", t_guard_success_does_not_log),
    ("70 GuardedStep two denials log two blocked lines", t_guard_two_denials_two_lines),
    ("71 GuardedStep returns the next step value", t_guard_passes_next_return),
    ("72 GuardedStep log still verifies after a denial", t_guard_log_verifies_after_deny),
    ("73 provider is detected as anthropic", t_auto_anthropic),
    ("74 provider is detected as openai", t_auto_openai),
    ("75 unknown provider name is denied", t_unknown_provider_name),
    ("76 HTTP 200 with refusal is still denied", t_http_200_refusal_denied),
    ("77 refusal wording after leading space is denied", t_wording_leading_space),
    ("78 refusal wording is matched without regard to case", t_wording_casefold),
    ("79 later use of cannot is allowed", t_cannot_later_allowed),
    ("80 openai content_filter on HTTP 200 is denied", t_oai_filter_http_200),
    ("81 anthropic refusal on HTTP 200 is denied", t_anth_refusal_http_200),
    ("82 allowed openai response returns the text", t_allow_returns_text),
]


def main():
    if len(CHECKS) != 82:
        print("FAIL expected 82 checks, got %d" % len(CHECKS))
        print("RESULT=FAIL")
        return 1
    passed = 0
    failed = 0
    for name, fn in CHECKS:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok = False
            name = name + " (error %s)" % type(exc).__name__
        if ok:
            passed += 1
            print("PASS " + name)
        else:
            failed += 1
            print("FAIL " + name)
    total = passed + failed
    print("%d/%d" % (passed, total))
    print("RESULT=" + ("PASS" if failed == 0 and total == 82 else "FAIL"))
    return 0 if failed == 0 and total == 82 else 1


if __name__ == "__main__":
    sys.exit(main())
