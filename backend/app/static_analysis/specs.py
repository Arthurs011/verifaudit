"""Source/sink/sanitizer specification registry (IRIS-style declarative specs)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

SPECS_PATH = Path(__file__).resolve().parent / "specs.yaml"


@dataclass
class Spec:
    key: str
    cwe: str
    cwe_name: str
    severity: str
    sources: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)
    sanitizers: list[dict] = field(default_factory=list)

    _source_re: list = field(default_factory=list, repr=False)
    _sink_re: list = field(default_factory=list, repr=False)
    _sanitizer_re: list = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._source_re = [re.compile(p) for p in self.sources]
        self._sink_re = [re.compile(p) for p in self.sinks]
        self._sanitizer_re = [re.compile(p) for e in self.sanitizers for p in e["patterns"]]


def load_specs(path: Path = SPECS_PATH) -> dict[str, Spec]:
    raw = yaml.safe_load(path.read_text())
    specs: dict[str, Spec] = {}
    for key, data in raw["categories"].items():
        spec = Spec(
            key=key,
            cwe=data["cwe"],
            cwe_name=data["cwe_name"],
            severity=data["severity"],
            sources=[p for s in data["sources"] for p in s["patterns"]],
            sinks=[p for s in data["sinks"] for p in s["patterns"]],
            sanitizers=data.get("sanitizers", []),
        )
        spec.__post_init__()
        specs[key] = spec
    return specs


@lru_cache(maxsize=1)
def get_specs() -> dict[str, Spec]:
    return load_specs()