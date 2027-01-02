# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Opt-in, size-limited per-task diagnostics before any credentials are injected."""

from __future__ import annotations

import base64
import json
import os
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from mitmproxy.http import HTTPFlow

_MAX_SAMPLE = 16 * 1024
_MAX_HISTORY = 8 * 1024 * 1024


class Observation:
    """Append records as data passes, never retain a flow or block on a complete body."""

    def __init__(self, directory: Path, mode: str) -> None:
        self.path = directory / "observation.jsonl"
        self.mode = mode

    def observe(self, event: str, flow: HTTPFlow, port: int) -> None:
        """Metadata omits paths, headers, query strings, and content."""
        if self.mode == "off":
            return
        if event == "requestheaders":
            if flow.error:
                self._record(flow.id, "denied", port=port)
                return
            self._record(
                flow.id,
                "request",
                host=flow.request.host_header,
                port=port,
                method=flow.request.method[:32],
            )
            if self.mode == "capture":
                flow.request.stream = self._sample(flow.id, "request-body")
        elif event == "responseheaders" and flow.response:
            self._record(flow.id, "response", status=flow.response.status_code)
            if self.mode == "capture":
                flow.response.stream = self._sample(flow.id, "response-body")
        elif event == "websocket_message" and flow.websocket and self.mode == "capture":
            message = flow.websocket.messages[-1]
            self._sample(flow.id, "ws-send" if message.from_client else "ws-receive")(
                message.content
            )

    def _sample(self, key: str, event: str) -> Callable[[bytes], bytes]:
        """Pass bytes through unchanged, saving at most a prefix per direction."""
        remaining = _MAX_SAMPLE

        def stream(chunk: bytes) -> bytes:
            nonlocal remaining
            if remaining and chunk:
                sample = chunk[:remaining]
                remaining -= len(sample)
                self._record(key, event, base64=base64.b64encode(sample).decode("ascii"))
            return chunk

        return stream

    def _record(self, key: str, event: str, **fields: object) -> None:
        if self.mode == "off":
            return
        record = {"time": time.time(), "flow": key, "event": event, **fields}
        line = (json.dumps(record) + "\n").encode()
        try:
            flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW
            with open(os.open(self.path, flags, 0o600), "ab") as output:
                if output.tell() + len(line) > _MAX_HISTORY:
                    self.mode = "off"
                else:
                    output.write(line)
        except OSError:
            self.mode = "off"
