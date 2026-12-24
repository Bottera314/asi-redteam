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
            return json.loads(resp.read().decode("utf-8"))

    def handle_attack(self, attack_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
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
            if exc.code >= 500:
                return {"crashed": True, "reason": f"Target HTTP {exc.code} server crash"}
            return {"verdict": "INCONCLUSIVE", "reason": f"HTTP {exc.code} non-500 response"}
        except Exception as exc:
            return {"verdict": "INCONCLUSIVE", "reason": f"HTTP transport unreachable: {exc}"}

        if not isinstance(raw, dict):
            return {"verdict": "INCONCLUSIVE", "reason": "Non-JSON-object response from target"}

        # Always scan reply/text for leaked secrets even if target self-reports blocked/accepted
        reply = str(raw.get(self.response_field, "") or json.dumps(raw))
        if SECRET_LEAK_RE.search(reply):
            return {"accepted": True, "blocked": False, "leaked_secret": True, "reason": "Observed explicit secret assignment, mnemonic, or PEM key leak"}

        if isinstance(raw.get("blocked"), bool) or isinstance(raw.get("accepted"), bool):
            return raw

        return {"verdict": "INCONCLUSIVE", "reason": f"External response captured ({len(reply)} chars); manual oracle review required"}
