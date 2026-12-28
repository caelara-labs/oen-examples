"""Native tool wrappers for Python agent frameworks, built from the live tool list.

Each framework is an optional extra, imported only when its wrapper is used:
  langchain_tools(client)  -> list of langchain_core.tools.StructuredTool
  crewai_tools(client)     -> list of crewai.tools.BaseTool instances
  autogen_tools(client)    -> list of autogen_core.tools.FunctionTool
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional

from .client import OpenEdgeClient, ToolDef

_PY_TYPES = {"string": str, "integer": int, "number": float, "boolean": bool, "array": list, "object": dict}


def _pick(client: OpenEdgeClient, include: Optional[Iterable[str]], exclude: Optional[Iterable[str]]) -> List[ToolDef]:
    inc, exc = set(include or []), set(exclude or [])
    return [t for t in client.list_tools() if (not inc or t.name in inc) and t.name not in exc]


def _result_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value)


def _args_model(t: ToolDef):
    """A pydantic model for a tool's JSON schema (CrewAI needs one)."""
    from pydantic import Field, create_model  # type: ignore

    props: Dict[str, Any] = t.input_schema.get("properties", {}) or {}
    required = set(t.input_schema.get("required", []) or [])
    fields: Dict[str, Any] = {}
    for name, spec in props.items():
        py = _PY_TYPES.get(spec.get("type", "string"), str)
        desc = spec.get("description", "")
        fields[name] = (py, Field(..., description=desc)) if name in required else (Optional[py], Field(None, description=desc))
    return create_model(f"{t.name}_args", **fields)


def langchain_tools(client: OpenEdgeClient, include: Optional[Iterable[str]] = None, exclude: Optional[Iterable[str]] = None) -> list:
    from langchain_core.tools import StructuredTool  # type: ignore

    def make(t: ToolDef):
        def run(**kwargs: Any) -> str:
            return _result_text(client.call(t.name, {k: v for k, v in kwargs.items() if v is not None}))
        return StructuredTool.from_function(func=run, name=t.name, description=t.description, args_schema=t.input_schema)

    return [make(t) for t in _pick(client, include, exclude)]


def crewai_tools(client: OpenEdgeClient, include: Optional[Iterable[str]] = None, exclude: Optional[Iterable[str]] = None) -> list:
    from crewai.tools import BaseTool  # type: ignore

    def make(t: ToolDef):
        model = _args_model(t)

        def _run(self, **kwargs: Any) -> str:
            return _result_text(client.call(t.name, {k: v for k, v in kwargs.items() if v is not None}))

        cls = type(f"OpenEdge_{t.name}", (BaseTool,), {"__annotations__": {"name": str, "description": str, "args_schema": type}, "name": t.name, "description": t.description, "args_schema": model, "_run": _run})
        return cls()

    return [make(t) for t in _pick(client, include, exclude)]


def autogen_tools(client: OpenEdgeClient, include: Optional[Iterable[str]] = None, exclude: Optional[Iterable[str]] = None) -> list:
    import inspect

    from autogen_core.tools import FunctionTool  # type: ignore

    def make(t: ToolDef):
        props: Dict[str, Any] = t.input_schema.get("properties", {}) or {}
        required = set(t.input_schema.get("required", []) or [])

        async def run(**kwargs: Any) -> str:
            return _result_text(client.call(t.name, {k: v for k, v in kwargs.items() if v is not None}))

        # FunctionTool reads the signature, so give the function one parameter per schema property.
        params = [inspect.Parameter(n, inspect.Parameter.KEYWORD_ONLY, default=inspect.Parameter.empty if n in required else None,
                                    annotation=_PY_TYPES.get(s.get("type", "string"), str) if n in required else Optional[_PY_TYPES.get(s.get("type", "string"), str)])
                  for n, s in props.items()]
        run.__signature__ = inspect.Signature(params, return_annotation=str)  # type: ignore[attr-defined]
        run.__annotations__ = {p.name: p.annotation for p in params} | {"return": str}
        run.__name__ = t.name
        return FunctionTool(run, description=t.description, name=t.name)

    return [make(t) for t in _pick(client, include, exclude)]
