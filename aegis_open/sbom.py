"""Zero-dependency CycloneDX 1.5 SBOM generator (EU CRA & NIS2 Art. 21(2)(d) Supply-Chain Compliance).

100% Python stdlib, zero network, strictly read-only.
Generates valid CycloneDX 1.5 JSON SBOMs either from:
- A local project directory (pyproject.toml / requirements*.txt + SHA-256 manifest), or
- A host/offline audit snapshot (installed Python & OS packages).
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

from . import __version__
from .models import HostSnapshot

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.*+-]+)?")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _purl_pypi(name: str, version: str) -> str:
    norm = re.sub(r"[-_.]+", "-", name.strip().lower())
    return f"pkg:pypi/{norm}@{version}" if version else f"pkg:pypi/{norm}"


def build_sbom_from_snapshot(snapshot: HostSnapshot) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 SBOM representing installed software on a monitored host."""
    now = datetime.now(timezone.utc).isoformat()
    components: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for pkg in snapshot.packages:
        name = str(pkg.get("name") or "").strip()
        ver = str(pkg.get("version") or "").strip()
        if not name or (name.lower(), ver) in seen:
            continue
        seen.add((name.lower(), ver))
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver or "unknown",
                "purl": _purl_pypi(name, ver),
            }
        )

    components.sort(key=lambda c: (c["name"].lower(), c["version"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [
                {
                    "vendor": "aegis-open",
                    "name": "aegis-open",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "device",
                "name": snapshot.hostname_label,
                "version": snapshot.os_version or snapshot.os_family,
                "description": f"Host software inventory SBOM ({snapshot.os_family})",
            },
        },
        "components": components,
    }


def build_sbom_from_project(project_dir: Path) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 SBOM from a local Python project (pyproject.toml & requirements*.txt)."""
    root = project_dir.resolve()
    if not root.is_dir():
        raise ValueError(f"Project directory does not exist: '{project_dir}'")

    proj_name = root.name
    proj_version = "0.0.0"
    proj_desc = "Python project SBOM generated offline by aegis-open"
    proj_license = ""
    deps: dict[tuple[str, str], str] = {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            raw_toml = pyproject.read_text(encoding="utf-8")
            if tomllib is not None:
                data = tomllib.loads(raw_toml)
                proj = data.get("project") or {}
                proj_name = str(proj.get("name") or proj_name)
                proj_version = str(proj.get("version") or proj_version)
                proj_desc = str(proj.get("description") or proj_desc)
                lic = proj.get("license")
                if isinstance(lic, dict):
                    proj_license = str(lic.get("text") or "")
                elif isinstance(lic, str):
                    proj_license = lic
                for dep_str in proj.get("dependencies") or []:
                    m = REQ_LINE_RE.match(str(dep_str))
                    if m:
                        deps[(m.group(1).lower(), m.group(2) or "unpinned")] = "pyproject.toml"
            else:
                # Minimal stdlib fallback for Python 3.9/3.10 without tomllib
                m_name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', raw_toml)
                m_ver = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', raw_toml)
                m_desc = re.search(r'(?m)^\s*description\s*=\s*"([^"]+)"', raw_toml)
                m_lic = re.search(r'(?m)^\s*license\s*=\s*\{\s*text\s*=\s*"([^"]+)"', raw_toml)
                if m_name:
                    proj_name = m_name.group(1)
                if m_ver:
                    proj_version = m_ver.group(1)
                if m_desc:
                    proj_desc = m_desc.group(1)
                if m_lic:
                    proj_license = m_lic.group(1)
                m_deps = re.search(r"(?s)dependencies\s*=\s*\[(.*?)\]", raw_toml)
                if m_deps:
                    for dep_item in re.findall(r'"([^"]+)"|\'([^\']+)\'', m_deps.group(1)):
                        dep_str = dep_item[0] or dep_item[1]
                        m = REQ_LINE_RE.match(dep_str)
                        if m:
                            deps[(m.group(1).lower(), m.group(2) or "unpinned")] = "pyproject.toml"
        except (OSError, ValueError):
            proj_desc = "Python project SBOM (pyproject.toml unreadable)"

    for req_file in sorted(root.glob("requirements*.txt")):
        if not req_file.is_file():
            continue
        try:
            for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith(("#", "-")):
                    continue
                m = REQ_LINE_RE.match(s)
                if m:
                    deps[(m.group(1).lower(), m.group(2) or "unpinned")] = req_file.name
        except OSError:
            continue

    components: list[dict[str, Any]] = []
    for (name, ver), source_file in sorted(deps.items()):
        comp: dict[str, Any] = {
            "type": "library",
            "name": name,
            "version": ver,
            "purl": _purl_pypi(name, "" if ver == "unpinned" else ver),
            "properties": [{"name": "aegis:declared_in", "value": source_file}],
        }
        components.append(comp)

    # Include SHA-256 hashes of key manifest files for supply-chain provenance
    manifest_hashes: list[dict[str, str]] = []
    for candidate in ("pyproject.toml", "LICENSE", "action.yml"):
        p = root / candidate
        if p.is_file():
            try:
                manifest_hashes.append({"name": f"aegis:sha256:{candidate}", "value": _sha256_file(p)})
            except OSError:
                continue

    meta_comp: dict[str, Any] = {
        "type": "application",
        "name": proj_name,
        "version": proj_version,
        "description": proj_desc,
        "properties": manifest_hashes,
    }
    if proj_license:
        meta_comp["licenses"] = [{"license": {"id": proj_license}}]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "aegis-open",
                    "name": "aegis-open",
                    "version": __version__,
                }
            ],
            "component": meta_comp,
        },
        "components": components,
    }


def render_sbom_terminal(sbom: dict[str, Any]) -> str:
    comp = sbom["metadata"]["component"]
    comps = sbom.get("components") or []
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — CycloneDX {sbom['specVersion']} SBOM Generator (EU CRA / NIS2)",
        sep,
        f"  Serial      : {sbom['serialNumber']}",
        f"  Subject     : {comp['name']} ({comp['type']} v{comp['version']})",
        f"  Components  : {len(comps)} third-party / installed component(s)",
        sep,
    ]
    if not comps:
        lines.append("\n  [ZERO EXTERNAL DEPENDENCIES] 0 third-party runtime packages declared.")
    else:
        for c in comps[:20]:
            lines.append(f"  - {c['name']}=={c['version']} ({c['purl']})")
        if len(comps) > 20:
            lines.append(f"  ... and {len(comps) - 20} additional component(s) in JSON output.")
    return "\n".join(lines) + "\n"
