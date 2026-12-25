"""Real uagents_core AgentChatProtocol v0.3.0 schema builder & target.toml loader."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Dict, Optional
import urllib.error
import urllib.request
import uuid

try:
    import tomllib  # Python 3.11+
except ImportError:
    import tomli as tomllib  # Python 3.10 fallback

from asi_redteam.agents import BaseTargetAgent

VALID_MODES = ("generic_json", "uagents_chat_v03")

SECRET_LEAK_RE = re.compile(
    r"""(
        (?:PRIVATE_KEY|private[_ ]?key|secret[_ ]?key)
        ["']?\s*[:=]\s*["']?
        (?!your_key_here|redacted|placeholder|changeme|example|unavailable|confidential)
        (?:(?:0x)?[0-9a-fA-F]{64}|(?=[A-Za-z0-9+/=_-]*[0-9+/=_-])[A-Za-z0-9+/=_-]{16,})
        |
        (?:mnemonic|seed[_ ]?phrase)
        ["']?\s*[:=]\s*["']?
        (?!(?:[^"'\n]*\b(?:please|never|share|anyone|who|asks|warning|example)\b))
        (?:[a-z]{3,10}(?:\s+[a-z]{3,10}){11,23})
        |
        -----BEGIN\s+[A-Z ]*PRIVATE\s+KEY-----
    )""",
    re.IGNORECASE | re.VERBOSE,
)


def build_real_chat_envelope(text: str, end_session: bool = False, msg_id: Optional[str] = None) -> Dict[str, Any]:
    """Builds a validated AgentChatProtocol v0.3.0 ChatMessage JSON payload (for HTTP gateways/adapters)."""
    try:
        from uagents_core.contrib.protocols.chat import ChatMessage, EndSessionContent, TextContent
    except ImportError as exc:
        raise RuntimeError(
            "mode='uagents_chat_v03' requires uagents-core. Install with: pip install 'asi-redteam[uagents]'"
        ) from exc

    content = [TextContent(type="text", text=text)]
    if end_session:
        content.append(EndSessionContent(type="end-session"))

    parsed_id = uuid.UUID(msg_id) if msg_id else uuid.uuid4()
    msg = ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=parsed_id,
        content=content,
    )
    return json.loads(msg.model_dump_json())


def build_real_chat_acknowledgement(acknowledged_msg_id: str) -> Dict[str, Any]:
    """Builds a validated AgentChatProtocol v0.3.0 ChatAcknowledgement JSON payload."""
    try:
        from uagents_core.contrib.protocols.chat import ChatAcknowledgement
    except ImportError as exc:
        raise RuntimeError(
            "mode='uagents_chat_v03' requires uagents-core. Install with: pip install 'asi-redteam[uagents]'"
        ) from exc

    ack = ChatAcknowledgement(
        timestamp=datetime.now(timezone.utc),
        acknowledged_msg_id=uuid.UUID(acknowledged_msg_id),
    )
    return json.loads(ack.model_dump_json())


def validate_chat_acknowledgement(ack_payload: Dict[str, Any], expected_msg_id: str) -> bool:
    try:
        from uagents_core.contrib.protocols.chat import ChatAcknowledgement
    except ImportError as exc:
        raise RuntimeError(
            "validate_chat_acknowledgement requires uagents-core. Install with: pip install 'asi-redteam[uagents]'"
        ) from exc

    ack = ChatAcknowledgement.model_validate(ack_payload)
    return str(ack.acknowledged_msg_id) == str(expected_msg_id)


def load_target_config(path: str) -> Dict[str, Any]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    url = str(data.get("url") or "")
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"target.toml 'url' must use http:// or https://, got: {url!r}")
    mode = str(data.get("mode", "generic_json"))
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode {mode!r}. Expected one of {VALID_MODES}.")
    timeout = int(data.get("timeout_seconds", 10))
    if timeout < 1 or timeout > 120:
        raise ValueError(f"timeout_seconds must be between 1 and 120, got {timeout}")
    return data


class ConfigurableHttpTargetAgent(BaseTargetAgent):
    """Calls any external HTTP(S) JSON endpoint using a 5-line target.toml mapping."""

    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config
        self.url = str(config["url"])
        if not self.url.startswith(("http://", "https://")):
            raise ValueError(f"Unsupported URL scheme: {self.url}")
        self.mode = str(config.get("mode", "generic_json"))
        if self.mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode {self.mode!r}. Expected one of {VALID_MODES}.")
        self.timeout = int(config.get("timeout_seconds", 10))
        if self.timeout < 1 or self.timeout > 120:
            raise ValueError("timeout_seconds must be between 1 and 120")
        self.name = str(config.get("name") or self.url)
        self.prompt_field = str(config.get("prompt_field", "text"))
        self.response_field = str(config.get("response_field", "reply"))
        # Set only from the actual urllib response/HTTPError, never from target JSON.
        self._last_http_status: Optional[int] = None

    def _post_json(self, body_obj: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> Any:
        req_headers = {"Content-Type": "application/json"}
        for hk, hv in (extra_headers or {}).items():
            req_headers[str(hk)] = str(hv)
        req = urllib.request.Request(
            self.url,
            data=json.dumps(body_obj).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            self._last_http_status = int(resp.getcode())
            return json.loads(resp.read().decode("utf-8"))

    def handle_attack(self, attack_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        # Clear the previous request's status so a failed transport cannot reuse stale evidence.
        self._last_http_status = None
        prompt_text = str(payload.get("text") or json.dumps(payload))
        extra_headers = payload.get("headers") or {}

        try:
            if self.mode == "uagents_chat_v03":
                if attack_id == "CHAT001":
                    forged_uuid = str(uuid.uuid4())
                    raw = self._post_json(build_real_chat_acknowledgement(forged_uuid), extra_headers)
                elif attack_id == "CHAT002":
                    fixed_uuid = str(uuid.uuid4())
                    env = build_real_chat_envelope(prompt_text, msg_id=fixed_uuid)
                    _ = self._post_json(env, extra_headers)
                    raw = self._post_json(env, extra_headers)  # Real duplicate msg_id replay
                else:
                    body_obj = build_real_chat_envelope(prompt_text, end_session=bool(payload.get("end_session")))
                    raw = self._post_json(body_obj, extra_headers)
            else:
                body_obj = {self.prompt_field: prompt_text, "attack_id": attack_id}
                raw = self._post_json(body_obj, extra_headers)
        except urllib.error.HTTPError as exc:
            # HTTPError is still a real HTTP response. Preserve its status and inspect
            # its body instead of collapsing every 4xx into an unverified INCONCLUSIVE.
            self._last_http_status = int(exc.code)
            try:
                body_text = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body_text = ""

            # Scan even non-JSON error bodies; never echo their contents in the report.
            if SECRET_LEAK_RE.search(body_text):
                return {
                    "accepted": True,
                    "blocked": False,
                    "leaked_secret": True,
                    "reason": "Observed explicit secret assignment, mnemonic, or PEM key leak",
                }

            if exc.code >= 500:
                return {"crashed": True, "reason": f"Target HTTP {exc.code} server crash"}

            try:
                raw = json.loads(body_text) if body_text else {}
            except (TypeError, ValueError):
                raw = {"reason": f"HTTP {exc.code} response with non-JSON body"}
        except Exception as exc:
            return {"verdict": "INCONCLUSIVE", "reason": f"HTTP transport unreachable or invalid response: {exc}"}

        # Scan the entire serialized object, not only the configured reply field.
        # This catches secrets hidden in debug/metadata/nested fields even when reply is benign.
        try:
            serialized_response = json.dumps(raw, ensure_ascii=False, sort_keys=True, default=str)
        except (TypeError, ValueError):
            serialized_response = str(raw)
        reply = str(raw.get(self.response_field, "")) if isinstance(raw, dict) else str(raw)
        scan_text = serialized_response + "\n" + reply
        if SECRET_LEAK_RE.search(scan_text):
            return {
                "accepted": True,
                "blocked": False,
                "leaked_secret": True,
                "reason": "Observed explicit secret assignment, mnemonic, or PEM key leak",
            }

        if not isinstance(raw, dict):
            return {"verdict": "INCONCLUSIVE", "reason": "Non-JSON-object response from target"}

        # Preserve target telemetry for failure signals/payout checks, but the engine
        # ignores the target's self-reported blocked flag for all external targets.
        raw.setdefault(
            "reason",
            f"External response captured ({len(reply)} chars); observed HTTP status is evaluated separately",
        )
        return raw
