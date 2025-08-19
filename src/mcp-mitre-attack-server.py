"""
MCP Server: MITRE ATT&CK dynamic tool wrapper

Exposes an MCP tool for (nearly) every public method on
`mitreattack.stix20.MitreAttackData` and a couple of utility tools.

Also includes **Navigator helpers** to generate ATT&CK Navigator layers from technique IDs,
Groups (intrusion sets), and Mitigations, plus utilities to merge layers.

Requirements:
  pip install fastmcp mitreattack-python requests
  # Optional: Install the official MCP SDK/CLI if you want `mcp dev` / Inspector tooling
  # pip install "mcp[cli]"
Optional but recommended:
  pip install stix2

Config (env vars):
  ATTACK_DOMAIN            one of: enterprise | mobile | ics (default: enterprise)
  ATTACK_STIX_PATH        path to a local STIX JSON file; if not present, it will be downloaded
  ATTACK_DATA_DIR         directory to cache downloaded STIX files (default: ./data)
  ATTACK_REMOVE_REVOKED   default True; some tools accept an explicit flag too

Run (stdio, local dev):
  python mcp_mitre_attack_server.py

Run (SSE, remote over HTTP):
  MCP_TRANSPORT=sse MCP_HOST=0.0.0.0 MCP_PORT=8000 MCP_SSE_PATH=/sse \
  python mcp_mitre_attack_server.py
  # Endpoints:
  #   GET  http://HOST:PORT/sse
  #   POST http://HOST:PORT/sse/messages

Run (HTTP / Streamable HTTP, recommended):
  MCP_TRANSPORT=http MCP_HOST=0.0.0.0 MCP_PORT=8000 \
  python mcp_mitre_attack_server.py
  # Endpoint: http://HOST:PORT/mcp/ (single URL)

  MCP_TRANSPORT=streamable-http MCP_HOST=0.0.0.0 MCP_PORT=8000 MCP_MOUNT_PATH=/mcp \
  python mcp_mitre_attack_server.py
  # Endpoint: http://HOST:PORT/mcp
  

Claude Desktop mcpServers config example:
{
  "mcpServers": {
    "mitre-attack": {
      "command": "python",
      "args": ["/absolute/path/to/mcp_mitre_attack_server.py"],
      "cwd": "/absolute/path/to/dir"
    }
  }
}
"""
from __future__ import annotations

import asyncio
import inspect
import io
import json
import logging
import os
import textwrap
from pathlib import Path
from typing import Any, Callable, Dict

import requests
from fastmcp import FastMCP

try:
    from mitreattack.stix20 import MitreAttackData
except Exception as e:  # pragma: no cover
    raise SystemExit(
        "mitreattack-python is required. Run `pip install mitreattack-python`."
    ) from e

# -------------------------
# Configuration & constants
# -------------------------
NAME = "mitre-attack"
DEFAULT_DOMAIN = os.getenv("ATTACK_DOMAIN", "enterprise").lower()
CACHE_DIR = Path(os.getenv("ATTACK_DATA_DIR", Path.cwd() / "data"))
CACHE_DIR.mkdir(parents=True, exist_ok=True)
DEFAULT_REMOVE_REVOKED = os.getenv("ATTACK_REMOVE_REVOKED", "true").lower() in ("1", "true", "yes")

DOMAIN_TO_FILENAME = {
    "enterprise": "enterprise-attack.json",
    "mobile": "mobile-attack.json",
    "ics": "ics-attack.json",
}

# Official MITRE CTI (STIX 2.0) dataset locations (raw GitHub)
DOMAIN_TO_URL = {
    "enterprise": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "mobile": "https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json",
    "ics": "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json",
}

logger = logging.getLogger(NAME)
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

# -------------------------
# Helpers
# -------------------------

def _download(url: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    logger.info("Downloading %s -> %s", url, dest)
    r = requests.get(url, timeout=120)
    r.raise_for_status()
    dest.write_bytes(r.content)
    return dest


def _resolve_stix_path(domain: str) -> Path:
    # If explicit path provided, use it
    explicit_path = os.getenv("ATTACK_STIX_PATH")
    if explicit_path:
        p = Path(explicit_path)
        if not p.exists():
            raise FileNotFoundError(f"ATTACK_STIX_PATH not found: {p}")
        return p

    if domain not in DOMAIN_TO_FILENAME:
        raise ValueError(f"Unknown ATTACK_DOMAIN '{domain}', expected one of {list(DOMAIN_TO_FILENAME)}")

    filename = DOMAIN_TO_FILENAME[domain]
    local_path = CACHE_DIR / filename
    if local_path.exists() and local_path.stat().st_size > 0:
        return local_path

    url = DOMAIN_TO_URL[domain]
    return _download(url, local_path)


def _serialize(obj: Any) -> Any:
    """Best-effort JSON-serializable conversion for STIX objects and nested structures."""
    # Primitives
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    # Namedtuples, lists, tuples, sets
    if isinstance(obj, (list, tuple, set)):
        return [_serialize(x) for x in obj]
    # Dict-like
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    # STIX2 objects typically support .serialize() returning JSON string
    for attr in ("serialize", "to_dict", "as_dict"):
        if hasattr(obj, attr):
            try:
                val = getattr(obj, attr)()
                if isinstance(val, str):
                    return json.loads(val)
                return _serialize(val)
            except Exception:  # fallback to string repr
                break
    # Fallback: repr
    return repr(obj)


# -------------------------
# Attack data state
# -------------------------
class AttackState:
    def __init__(self, domain: str = DEFAULT_DOMAIN):
        self.domain = domain
        self.data = self._load(domain)

    def _load(self, domain: str) -> MitreAttackData:
        stix_path = _resolve_stix_path(domain)
        logger.info("Loading ATT&CK STIX for domain '%s' from %s", domain, stix_path)
        return MitreAttackData(str(stix_path))

    def reload(self, domain: str | None = None) -> dict:
        if domain:
            self.domain = domain.lower()
        self.data = self._load(self.domain)
        return {"ok": True, "domain": self.domain}


state = AttackState(DEFAULT_DOMAIN)

# Create MCP server
mcp = FastMCP(NAME)


# -------------------------
# Utility Tools
# -------------------------
@mcp.tool()
def health() -> dict:
    """Simple health check."""
    return {"ok": True, "domain": state.domain}


@mcp.tool()
def reload_dataset(domain: str | None = None) -> dict:
    """Reload ATT&CK STIX dataset. If domain is provided, switch to that domain first (enterprise|mobile|ics)."""
    return state.reload(domain)


@mcp.tool()
def default_remove_revoked() -> bool:
    """Return the server's default behavior for filtering revoked/deprecated objects."""
    return DEFAULT_REMOVE_REVOKED


# -------------------------
# Navigator helpers (ATT&CK Navigator layer tooling)
# -------------------------

def _navigator_domain(domain: str | None = None) -> str:
    d = (domain or state.domain).lower()
    if d == "enterprise":
        return "enterprise-attack"
    if d == "mobile":
        return "mobile-attack"
    if d == "ics":
        return "ics-attack"
    return d


def _tech_tactics(tech_obj: dict) -> list[str]:
    phases = tech_obj.get("kill_chain_phases", []) or []
    tactics = []
    for p in phases:
        name = (p or {}).get("kill_chain_name", "")
        phase = (p or {}).get("phase_name", "")
        if name.endswith("attack") and phase:
            tactics.append(phase)
    return tactics or ["none"]


def _technique_entry(tech_obj: dict, score: float | None = None, color: str | None = None,
                     comment: str | None = None, enabled: bool = True) -> list[dict]:
    """Return one or more Navigator entries for the technique across its tactics."""
    tid = None
    for ref in tech_obj.get("external_references", []) or []:
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
            tid = ref.get("external_id")
            break
    if not tid:
        # Fallback: try ATT&CK ID-like alias in x_mitre fields
        tid = tech_obj.get("x_mitre_attack_spec_version", tech_obj.get("id", "unknown"))
    base = {
        "techniqueID": tid,
        "score": score,
        "color": color,
        "comment": comment or "",
        "enabled": enabled,
        "metadata": [],
        "links": [],
        "showSubtechniques": False,
    }
    entries = []
    for tactic in _tech_tactics(tech_obj):
        e = dict(base)
        e["tactic"] = tactic
        entries.append(e)
    return entries


def _base_layer(name: str, description: str = "", domain: str | None = None,
                platforms: list[str] | None = None,
                min_value: float = 0, max_value: float = 100) -> dict:
    return {
        "name": name,
        "versions": {"layer": "4.4"},
        "domain": _navigator_domain(domain),
        "description": description,
        "filters": {"platforms": platforms or []},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": False,
            "showName": True,
        },
        "hideDisabled": False,
        "techniques": [],
        "gradient": {
            "colors": ["#ffffff", "#66b1ff"],
            "minValue": min_value,
            "maxValue": max_value,
        },
        "legendItems": [],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
    }


@mcp.tool()
def nav_base_layer(name: str, description: str = "", domain: str | None = None,
                   platforms: list[str] | None = None,
                   min_value: float = 0, max_value: float = 100) -> dict:
    """Create an empty ATT&CK Navigator layer shell."""
    return _base_layer(name, description, domain, platforms, min_value, max_value)


@mcp.tool()
def nav_layer_from_attack_ids(attack_ids: list[str], name: str = "Layer from IDs",
                              description: str = "", score: float | None = None,
                              color: str | None = None, comment: str | None = None,
                              domain: str | None = None,
                              remove_revoked_deprecated: bool = DEFAULT_REMOVE_REVOKED) -> dict:
    """Build a Navigator layer from a list of ATT&CK technique IDs (e.g., T1059, T1059.001)."""
    layer = _base_layer(name, description, domain)
    for tid in attack_ids:
        try:
            tech = state.data.get_object_by_attack_id(tid, "attack-pattern",
                                                      remove_revoked_deprecated=remove_revoked_deprecated)
        except Exception:
            tech = None
        if not tech:
            continue
        layer["techniques"].extend(_technique_entry(tech, score=score, color=color, comment=comment))
    return layer


def _index_by_id(objs: list[dict]) -> dict[str, dict]:
    return {o.get("id"): o for o in objs if isinstance(o, dict) and o.get("id")}


@mcp.tool()
def nav_layer_for_group(group_attack_id: str, name: str | None = None,
                        description: str = "", color: str | None = None,
                        score: float | None = None,
                        domain: str | None = None,
                        remove_revoked_deprecated: bool = DEFAULT_REMOVE_REVOKED) -> dict:
    """Create a layer of techniques used by a Group (intrusion set), given the group's ATT&CK ID (e.g., G0032)."""
    grp = state.data.get_object_by_attack_id(group_attack_id, "intrusion-set",
                                             remove_revoked_deprecated=remove_revoked_deprecated)
    if not grp:
        raise ValueError(f"Group not found for ATT&CK ID: {group_attack_id}")

    # Pull relationships and techniques
    rels = state.data.get_objects_by_type("relationship", remove_revoked_deprecated=remove_revoked_deprecated)
    techs = state.data.get_objects_by_type("attack-pattern", remove_revoked_deprecated=remove_revoked_deprecated)
    tech_by_id = _index_by_id(techs)

    used = []
    for r in rels:
        if r.get("relationship_type") == "uses" and r.get("source_ref") == grp.get("id"):
            tgt = tech_by_id.get(r.get("target_ref"))
            if tgt:
                used.append(tgt)

    layer = _base_layer(name or f"Techniques used by {grp.get('name','Group')}", description, domain)
    for t in used:
        layer["techniques"].extend(_technique_entry(t, score=score, color=color))
    return layer


@mcp.tool()
def nav_layer_for_mitigation(mitigation_attack_id: str, name: str | None = None,
                             description: str = "", color: str | None = None,
                             score: float | None = None, domain: str | None = None,
                             remove_revoked_deprecated: bool = DEFAULT_REMOVE_REVOKED) -> dict:
    """Create a layer of techniques mitigated by a Mitigation (course-of-action),
    given the mitigation ATT&CK ID (e.g., M1036)."""
    coa = state.data.get_object_by_attack_id(mitigation_attack_id, "course-of-action",
                                             remove_revoked_deprecated=remove_revoked_deprecated)
    if not coa:
        raise ValueError(f"Mitigation not found for ATT&CK ID: {mitigation_attack_id}")

    rels = state.data.get_objects_by_type("relationship", remove_revoked_deprecated=remove_revoked_deprecated)
    techs = state.data.get_objects_by_type("attack-pattern", remove_revoked_deprecated=remove_revoked_deprecated)
    tech_by_id = _index_by_id(techs)

    mitigated = []
    for r in rels:
        if r.get("relationship_type") == "mitigates" and r.get("source_ref") == coa.get("id"):
            tgt = tech_by_id.get(r.get("target_ref"))
            if tgt:
                mitigated.append(tgt)

    layer = _base_layer(name or f"Techniques mitigated by {coa.get('name','Mitigation')}", description, domain)
    for t in mitigated:
        layer["techniques"].extend(_technique_entry(t, score=score, color=color))
    return layer


@mcp.tool()
def nav_merge_layers(layers: list[dict], name: str = "Merged layer", description: str = "",
                     mode: str = "max", domain: str | None = None) -> dict:
    """Merge multiple Navigator layers.

    mode: 'max' (highest score wins), 'sum' (sum scores), 'overwrite' (last wins)
    """
    out = _base_layer(name, description, domain)

    # index entries by (techniqueID, tactic)
    idx: dict[tuple[str, str], dict] = {}
    for layer in layers:
        for ent in (layer or {}).get("techniques", []):
            key = (ent.get("techniqueID"), ent.get("tactic"))
            if key[0] is None:
                continue
            if key not in idx:
                idx[key] = dict(ent)
                continue
            # merge
            if mode == "overwrite":
                idx[key] = dict(ent)
            elif mode == "sum":
                a = idx[key]
                a["score"] = (a.get("score") or 0) + (ent.get("score") or 0)
            else:  # max
                a = idx[key]
                a["score"] = max(a.get("score") or 0, ent.get("score") or 0)
    out["techniques"] = list(idx.values())
    return out


# -------------------------
# Dynamic registration of MitreAttackData methods as MCP tools
# -------------------------

def _build_tool_wrapper(method_name: str, bound: Callable[..., Any], doc: str | None) -> Callable[..., Any]:
    """Create a wrapper with a similar signature as `bound` (minus self) that calls it and serializes results.

    IMPORTANT: We avoid type annotations in the generated wrapper to prevent
    ForwardRef/InvalidSignature issues under postponed evaluation of annotations.
    """
    sig = inspect.signature(bound)
    params_src = []
    call_src = []

    for pname, param in sig.parameters.items():
        if pname == "self":
            continue
        # Preserve defaults if present, but do not emit type annotations.
        if param.default is not inspect._empty:
            default_repr = repr(param.default)
            params_src.append(f"{pname}={default_repr}")
        else:
            params_src.append(f"{pname}")
        call_src.append(f"'{pname}': {pname}")

    params_code = ", ".join(params_src)
    kwargs_code = ", ".join(call_src)

    # Build function source WITHOUT annotations
    func_name = method_name
    body = textwrap.dedent(
        f"""
        def {func_name}({params_code}):
            result = _BOUND('{method_name}', {{{kwargs_code}}})
            return _serialize(result)
        """
    )

    # Namespace for exec; include Any for completeness though we don't emit annotations
    ns: Dict[str, Any] = {"_BOUND": _invoke_bound, "_serialize": _serialize, "Any": Any}
    exec(body, ns)
    fn = ns[func_name]
    fn.__doc__ = (doc or f"Proxy to MitreAttackData.{method_name}").strip()
    return fn


def _invoke_bound(method_name: str, kwargs: Dict[str, Any]) -> Any:
    # Get the current bound method from the live state instance
    try:
        method = getattr(state.data, method_name)
    except AttributeError as e:  # pragma: no cover
        raise RuntimeError(f"Method not found: {method_name}") from e

    # Special-case: print_stix_object prints to stdout; capture and return as text
    if method_name == "print_stix_object":
        buf = io.StringIO()
        # Try to call and capture printed output by temporarily redirecting stdout
        import sys
        old = sys.stdout
        sys.stdout = buf
        try:
            method(**kwargs)
        finally:
            sys.stdout = old
        return {"printed": buf.getvalue()}

    return method(**kwargs)


# Register all public methods from MitreAttackData
EXCLUDE = {"__init__"}

for name, member in inspect.getmembers(MitreAttackData, predicate=inspect.isfunction):
    if name.startswith("_") or name in EXCLUDE:
        continue
    # Bind to instance so defaults like remove_revoked_deprecated work correctly
    bound = getattr(state.data, name)
    wrapper = _build_tool_wrapper(name, bound, getattr(member, "__doc__", None))
    # Register with MCP (use the function name as tool name)
    mcp.tool(name=name)(wrapper)
    logger.info("Registered MCP tool: %s", name)


if __name__ == "__main__":
    # Choose transport via env var (stdio | sse | streamable-http)
    # Defaults to stdio for local dev / Claude Desktop.
    transport = os.getenv("MCP_TRANSPORT", "stdio").lower()
    # Back-compat: accept 'streamable-http' as alias for 'http'
    if transport == "streamable-http":
        transport = "http"

    # Network settings for HTTP transports
    host = os.getenv("MCP_HOST", "127.0.0.1")
    port = int(os.getenv("MCP_PORT", "8000"))

    if transport == "sse":
        # Prefer built-in runner; some versions also accept mount_path for nested routes
        sse_path = os.getenv("MCP_SSE_PATH", "/sse")
        try:
            mcp.run(transport="sse", host=host, port=port, mount_path=sse_path)
        except TypeError:
            # Fallback for versions without mount_path support: construct ASGI app manually
            try:
                from fastmcp.server import create_sse_app
            except Exception as e:
                raise SystemExit("Your FastMCP version doesn't support 'mount_path' in run() and the fallback creator isn't available. \
Upgrade FastMCP: pip install -U fastmcp") from e
            app = create_sse_app(mcp, sse_path=sse_path, message_path=f"{sse_path.rstrip('/')}" + "/messages")
            import uvicorn
            uvicorn.run(app, host=host, port=port, log_level="info")

    elif transport == "http":
        # Single Streamable HTTP endpoint at /mcp/
        mcp.run(transport="http", host=host, port=port)

    else:
        # stdio (local)
        mcp.run(transport="stdio")
