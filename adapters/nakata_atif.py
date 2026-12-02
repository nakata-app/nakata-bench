"""Convert Nakata CLI stream-json events to Harbor ATIF-v1.8.

Only observables from the stream are represented. No fabricated reasoning,
inference counts, timestamps, or per-step token/cost attribution.
"""
from __future__ import annotations

import json
import math
import os
import stat
from pathlib import Path
from typing import Any


# Hard upper bound on raw evaluator NDJSON, not a token/context budget.
# Protects the post-run worker from FIFO stalls and runaway memory ingestion.
_MAX_STREAM_JSON_BYTES = 32 * 1024 * 1024


def _read_source_log(source: Path) -> list[str]:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not nonblock:
        raise ValueError("unsafe ATIF source read unavailable")
    try:
        fd = os.open(source, os.O_RDONLY | nofollow | nonblock)
    except OSError:
        raise ValueError("unsafe ATIF source log") from None
    try:
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError("unsafe ATIF source log: not a private regular file")
            if metadata.st_size > _MAX_STREAM_JSON_BYTES:
                raise ValueError("ATIF source log exceeds size limit")
            payload = stream.read(_MAX_STREAM_JSON_BYTES + 1)
            if len(payload) > _MAX_STREAM_JSON_BYTES:
                raise ValueError("ATIF source log exceeds size limit")
    except OSError:
        raise ValueError("unsafe ATIF source log") from None
    try:
        return payload.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        raise ValueError("ATIF source log contains invalid UTF-8") from None


def _valid_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    return isinstance(value, float) and math.isfinite(value) and value >= 0


def build_trajectory(
    lines: list[str], instruction: str, model: str, version: str = "unknown"
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [{"step_id": 1, "source": "user", "message": instruction}]
    call_owners: dict[str, dict[str, Any]] = {}
    seen_call_ids: set[str] = set()
    current: dict[str, Any] | None = None
    terminal: dict[str, Any] | None = None
    saw_terminal_error = False

    def new_step() -> dict[str, Any]:
        step: dict[str, Any] = {"step_id": len(steps) + 1, "source": "agent", "message": ""}
        steps.append(step)
        return step

    for position, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid stream-json event at line {position + 1}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"non-object event at line {position + 1}")
        typ = event.get("type")
        if terminal is not None:
            raise ValueError("stream-json events after terminal result")
        if saw_terminal_error and typ != "result":
            raise ValueError("stream-json events after error event")
        if typ == "result":
            terminal = event
            continue
        if typ == "text":
            content = event.get("content")
            if not isinstance(content, str):
                raise ValueError("text event has invalid content")
            if current is None or "observation" in current:
                current = new_step()
            current["message"] += content
        elif typ == "tool_call":
            call_id, function_name, arguments = event.get("id"), event.get("name"), event.get("input")
            if not isinstance(call_id, str) or not call_id or call_id in seen_call_ids:
                raise ValueError("duplicate or invalid tool call id")
            if not isinstance(function_name, str) or not function_name or not isinstance(arguments, dict):
                raise ValueError("invalid tool call name or arguments")
            if current is None or "observation" in current:
                current = new_step()
            current.setdefault("tool_calls", []).append({
                "tool_call_id": call_id, "function_name": function_name, "arguments": arguments
            })
            call_owners[call_id] = current
            seen_call_ids.add(call_id)
        elif typ == "tool_result":
            call_id = event.get("id")
            if not isinstance(call_id, str) or call_id not in call_owners:
                raise ValueError("unknown tool result id")
            owner = call_owners.pop(call_id)
            content = event.get("content")
            if not isinstance(content, str):
                raise ValueError("invalid tool result content")
            if not isinstance(event.get("is_error"), bool):
                raise ValueError("tool result has invalid is_error flag")
            owner.setdefault("observation", {"results": []})["results"].append({
                "source_call_id": call_id,
                "content": content,
                "extra": {"is_error": event.get("is_error") is True},
            })
            # A tool result seals this model action; next text is a new turn.
            current = None
        elif typ == "error":
            content = event.get("content")
            if not isinstance(content, str):
                raise ValueError("invalid error event")
            saw_terminal_error = True
            current = new_step()
            current["message"] = content
        elif typ in ("status", "tool_output", "tool_progress", "steered"):
            # Status/progress are not LLM turns; never invent them as agent
            # messages. Mid-run steering is additional user context, however.
            if typ == "steered":
                content = event.get("content")
                if isinstance(content, str):
                    steps.append({"step_id": len(steps) + 1, "source": "user", "message": content})
                    current = None
        else:
            raise ValueError(f"unsupported stream-json event type {typ!r}")

    if terminal is None or not isinstance(terminal.get("is_error"), bool):
        raise ValueError("missing or invalid terminal result")
    if "subtype" in terminal:
        subtype = terminal["subtype"]
        if subtype not in ("success", "error") or (
            (subtype == "error") != terminal["is_error"]
        ):
            raise ValueError("invalid terminal contradiction")
    if saw_terminal_error and not terminal["is_error"]:
        raise ValueError("stream-json error cannot become terminal success")
    if not terminal["is_error"] and call_owners:
        # Harbor's Pydantic ATIF schema accepts an action with no observation.
        # Do not export that incomplete tool execution as a successful run.
        # Keep pending tool IDs and private arguments out of error messages.
        raise ValueError("successful stream-json has unresolved tool calls")
    usage = terminal.get("usage")
    metrics: dict[str, Any] = {"total_steps": len(steps)}
    if isinstance(usage, dict):
        for name, keys in (
            ("total_prompt_tokens", ("input", "input_tokens")),
            ("total_completion_tokens", ("output", "output_tokens")),
            ("total_cached_tokens", ("cacheHit", "cache_hit", "cached_tokens")),
            ("total_cost_usd", ("cost_usd", "cost")),
        ):
            for key in keys:
                value = usage.get(key)
                if _valid_number(value):
                    metrics[name] = value
                    break

    result: dict[str, Any] = {
        "schema_version": "ATIF-v1.8",
        "agent": {"name": "nakata", "version": version, "model_name": model},
        "steps": steps,
        "final_metrics": metrics,
        "extra": {"terminal_status": "error" if terminal["is_error"] else "success"},
    }
    session_id = terminal.get("session_id")
    if isinstance(session_id, str) and session_id:
        result["session_id"] = session_id
    return result


def convert_log(
    source: Path, destination: Path, instruction: str, model: str, version: str = "unknown",
    *, require_success: bool = False,
) -> dict[str, Any]:
    trajectory = build_trajectory(_read_source_log(source), instruction, model, version)
    # A zero shell exit marker is necessary, not sufficient, for Harbor
    # success. In the installed post-run path require an explicitly successful
    # terminal before any file is created, replaced or metrics are assigned.
    # Other callers may intentionally export failed trajectories as evidence.
    if require_success and trajectory["extra"]["terminal_status"] != "success":
        raise ValueError("ATIF terminal failure contradicts zero CLI exit")
    # Write a validated-in-memory document before replacing the destination.
    # The temp file is colocated with the final artifact (atomic rename).
    destination.parent.mkdir(parents=True, exist_ok=True)
    import tempfile

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent,
                                         prefix=".trajectory-", suffix=".json", delete=False) as temp:
            temp_path = Path(temp.name)
            json.dump(trajectory, temp, indent=2, ensure_ascii=False)
            temp.write("\n")
        os.replace(temp_path, destination)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return trajectory
