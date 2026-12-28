# HTTP 200 silent-refusal guard

This folder is a reference example for gn413. It is a runnable check, not a production gate.

A model provider can return HTTP 200 and still refuse. The guard reads the status code, the stop or finish reason, refusal fields, refusal wording at the start of the output, and the required output fields. It covers Anthropic Messages and OpenAI Chat Completions.

`check_response` returns the output on success and raises `Blocked` with one fixed reason on denial. `evaluate_response` returns `allowed=False` with the same reason. `GuardedStep.run` calls the next step only after `check_response` passes. On denial it logs one blocked line to `FailureLog`.

## Run

From the repository root.

```sh
python3 -I -S examples/http200-silent-refusal/test_silent_refusal.py
```

A passing run prints 82 of 82 and `RESULT=PASS`.

## Limits

The wording check looks only at the start of the output. A later sentence that uses the same words is not treated as a refusal. The guard does not call a provider and does not decide whether a refusal was correct.
