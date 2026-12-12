"""Core CycloneDX 1.6 AI Bill of Materials (AIBOM) scanner and emitter."""
import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


class AIBOMValidationError(ValueError):
    """Raised when input artifacts fail AIBOM schema or policy validation."""


class ComponentType(str, Enum):
    MODEL = "machine-learning-model"
    DATASET = "data"
    PROMPT_TEMPLATE = "file"
    MCP_SERVER = "service"
    CONFIG = "file"
    LIBRARY = "library"


class LicenseRisk(str, Enum):
    PERMISSIVE = "permissive"
    COPYLEFT = "copyleft"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"


_LICENSE_RISK_MAP: Dict[str, LicenseRisk] = {
    "MIT": LicenseRisk.PERMISSIVE,
    "APACHE-2.0": LicenseRisk.PERMISSIVE,
    "BSD-2-CLAUSE": LicenseRisk.PERMISSIVE,
    "BSD-3-CLAUSE": LicenseRisk.PERMISSIVE,
    "ISC": LicenseRisk.PERMISSIVE,
    "CC-BY-4.0": LicenseRisk.PERMISSIVE,
    "CC0-1.0": LicenseRisk.PERMISSIVE,
    "GPL-3.0": LicenseRisk.COPYLEFT,
    "GPL-3.0-ONLY": LicenseRisk.COPYLEFT,
    "AGPL-3.0": LicenseRisk.COPYLEFT,
    "LGPL-3.0": LicenseRisk.COPYLEFT,
    "MPL-2.0": LicenseRisk.COPYLEFT,
    "PROPRIETARY": LicenseRisk.PROPRIETARY,
    "COMMERCIAL": LicenseRisk.PROPRIETARY,
}

_KNOWN_MODEL_RE = re.compile(
    r"\b("
    r"gpt-[345][a-z0-9._-]*|"
    r"o[134](?:-[a-z0-9._-]+)?|"
    r"claude-[234](?:-[a-z0-9._-]+)+|"
    r"gemini-[123](?:\.[0-9]+)?-[a-z0-9._-]+|"
    r"llama-?[234](?:\.[0-9]+)?-[a-z0-9._-]+|"
    r"mistral-[a-z0-9._-]+|"
    r"qwen[0-9.]*-[a-z0-9._-]+|"
    r"deepseek-[a-z0-9._-]+|"
    r"text-embedding-[a-z0-9._-]+"
    r")\b",
    re.IGNORECASE,
)
_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+]+)")
_PROMPT_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
_DATASET_EXTS = (".jsonl", ".parquet", ".csv", ".tsv", ".arrow")
_PROMPT_EXTS = (".prompt", ".jinja", ".j2")
_CONFIG_EXTS = (".json", ".yaml", ".yml", ".toml", ".ini", ".cfg")
_CODE_EXTS = (".py", ".ts", ".js", ".md", ".txt")
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _classify_license(license_id: Optional[str]) -> Tuple[str, LicenseRisk]:
    if not license_id or not license_id.strip():
        return "UNKNOWN", LicenseRisk.UNKNOWN
    norm = license_id.strip()
    risk = _LICENSE_RISK_MAP.get(norm.upper(), LicenseRisk.UNKNOWN)
    if risk == LicenseRisk.UNKNOWN and any(tok in norm.upper() for tok in ("MIT", "APACHE", "BSD")):
        risk = LicenseRisk.PERMISSIVE
    return norm, risk


@dataclass
class ComponentRecord:
    """Single CycloneDX component representing an AI model, prompt, dataset, MCP server, or config."""

    bom_ref: str
    name: str
    component_type: ComponentType
    version: str = "0.0.0"
    sha256: str = ""
    purl: Optional[str] = None
    license_id: str = "UNKNOWN"
    license_risk: LicenseRisk = LicenseRisk.UNKNOWN
    source_path: str = ""
    properties: Dict[str, str] = field(default_factory=dict)

    def to_cyclonedx_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "bom-ref": self.bom_ref,
            "type": self.component_type.value,
            "name": self.name,
            "version": self.version,
        }
        if self.purl:
            payload["purl"] = self.purl
        if self.sha256:
            payload["hashes"] = [{"alg": "SHA-256", "content": self.sha256}]
        if self.license_id and self.license_id != "UNKNOWN":
            payload["licenses"] = [{"license": {"id": self.license_id}}]
        props = dict(self.properties)
        props["aibom:licenseRisk"] = self.license_risk.value
        if self.source_path:
            props["aibom:sourcePath"] = self.source_path
        payload["properties"] = [{"name": k, "value": str(v)} for k, v in sorted(props.items())]
        return payload


@dataclass
class DependencyEdge:
    """Directed dependency edge in CycloneDX BOM."""

    ref: str
    depends_on: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"ref": self.ref, "dependsOn": list(self.depends_on)}


@dataclass
class LicenseInventory:
    """Aggregated license counts and risk summary across BOM components."""

    total_components: int
    by_license: Dict[str, int]
    by_risk: Dict[str, int]
    unknown_components: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_components": self.total_components,
            "by_license": dict(self.by_license),
            "by_risk": dict(self.by_risk),
            "unknown_components": list(self.unknown_components),
        }


@dataclass
class AIBOMDocument:
    """CycloneDX 1.6 AI Bill of Materials document."""

    project_name: str
    project_version: str
    serial_number: str
    components: List[ComponentRecord]
    dependencies: List[DependencyEdge]
    license_inventory: LicenseInventory
    bom_format: str = "CycloneDX"
    spec_version: str = "1.6"
    version: int = 1

    def to_cyclonedx_dict(self) -> Dict[str, Any]:
        root_ref = f"app:{self.project_name}@{self.project_version}"
        return {
            "bomFormat": self.bom_format,
            "specVersion": self.spec_version,
            "serialNumber": self.serial_number,
            "version": self.version,
            "metadata": {
                "component": {
                    "bom-ref": root_ref,
                    "type": "application",
                    "name": self.project_name,
                    "version": self.project_version,
                },
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "name": "aibom-cyclonedx-generator",
                            "version": "0.1.0",
                        }
                    ]
                },
            },
            "components": [c.to_cyclonedx_dict() for c in self.components],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "properties": [
                {"name": "aibom:totalComponents", "value": str(len(self.components))},
                {
                    "name": "aibom:unknownLicenseCount",
                    "value": str(len(self.license_inventory.unknown_components)),
                },
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_cyclonedx_dict(), indent=indent, sort_keys=False)


class AIBOMScanner:
    """Deterministic repository and artifact scanner producing CycloneDX 1.6 AIBOMs."""

    def __init__(self, fail_on_unknown_license: bool = False) -> None:
        self.fail_on_unknown_license = fail_on_unknown_license

    def scan_directory(
        self,
        root_dir: str,
        project_name: Optional[str] = None,
        project_version: str = "0.1.0",
    ) -> AIBOMDocument:
        """Walk a repository directory on disk and generate an AIBOMDocument."""
        if not os.path.isdir(root_dir):
            raise AIBOMValidationError(f"Root directory does not exist: {root_dir}")

        artifacts: Dict[str, str] = {}
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(full_path, root_dir).replace("\\", "/")
                lower = fname.lower()
                if lower.endswith(_DATASET_EXTS):
                    with open(full_path, "rb") as fh:
                        raw = fh.read(1024 * 1024)
                    artifacts[rel_path] = f"__BINARY_SHA256__:{_sha256_bytes(raw)}:{len(raw)}"
                elif lower.endswith(_PROMPT_EXTS + _CONFIG_EXTS + _CODE_EXTS) or fname in (
                    "requirements.txt",
                    "LICENSE",
                ):
                    with open(full_path, "r", encoding="utf-8", errors="replace") as fh:
                        artifacts[rel_path] = fh.read()

        resolved_name = project_name or os.path.basename(os.path.abspath(root_dir)) or "ai-project"
        return self.scan_artifacts(artifacts, project_name=resolved_name, project_version=project_version)

    def scan_artifacts(
        self,
        artifacts: Dict[str, str],
        project_name: str = "ai-project",
        project_version: str = "0.1.0",
    ) -> AIBOMDocument:
        """Scan an in-memory map of relative path -> text content and emit an AIBOMDocument."""
        if not project_name or not project_name.strip():
            raise AIBOMValidationError("project_name must be a non-empty string")
        if not artifacts:
            raise AIBOMValidationError("artifacts map cannot be empty")

        components: Dict[str, ComponentRecord] = {}
        root_deps: Set[str] = set()
        artifact_deps: Dict[str, Set[str]] = {}

        repo_license = self._detect_repo_license(artifacts)

        for rel_path in sorted(artifacts.keys()):
            norm_path = rel_path.replace("\\", "/").lstrip("./")
            content = artifacts[rel_path]
            file_hash = self._compute_artifact_hash(content)
            file_lic = self._extract_inline_license(content) or repo_license
            lic_id, lic_risk = _classify_license(file_lic)

            lower = norm_path.lower()
            if lower.endswith(_DATASET_EXTS):
                ref = f"dataset:{norm_path}"
                components[ref] = ComponentRecord(
                    bom_ref=ref,
                    name=os.path.basename(norm_path),
                    component_type=ComponentType.DATASET,
                    version="1.0.0",
                    sha256=file_hash,
                    license_id=lic_id,
                    license_risk=lic_risk,
                    source_path=norm_path,
                    properties={"aibom:assetKind": "dataset"},
                )
                root_deps.add(ref)
                continue

            if lower.endswith(_PROMPT_EXTS) or "prompts/" in lower:
                vars_found = sorted(set(_PROMPT_VAR_RE.findall(content)))
                ref = f"prompt:{norm_path}"
                components[ref] = ComponentRecord(
                    bom_ref=ref,
                    name=os.path.basename(norm_path),
                    component_type=ComponentType.PROMPT_TEMPLATE,
                    version="1.0.0",
                    sha256=file_hash,
                    license_id=lic_id,
                    license_risk=lic_risk,
                    source_path=norm_path,
                    properties={
                        "aibom:assetKind": "prompt-template",
                        "aibom:templateVars": ",".join(vars_found) if vars_found else "none",
                    },
                )
                root_deps.add(ref)

            parsed_json = self._try_parse_json(content) if lower.endswith(".json") else None
            if parsed_json is not None and isinstance(parsed_json, dict):
                self._extract_from_json(
                    norm_path,
                    parsed_json,
                    file_hash,
                    lic_id,
                    lic_risk,
                    components,
                    root_deps,
                    artifact_deps,
                )

            if os.path.basename(lower) == "requirements.txt":
                self._extract_requirements(content, lic_id, lic_risk, norm_path, components, root_deps)

            # Extract referenced model identifiers from any text/config/code file
            for model_id in sorted(set(_KNOWN_MODEL_RE.findall(content))):
                model_norm = model_id.lower()
                m_ref = f"model:{model_norm}"
                if m_ref not in components:
                    components[m_ref] = ComponentRecord(
                        bom_ref=m_ref,
                        name=model_norm,
                        component_type=ComponentType.MODEL,
                        version="unspecified",
                        sha256=_sha256_text(model_norm),
                        purl=f"pkg:ai-model/{model_norm}",
                        license_id="PROPRIETARY" if self._is_hosted_model(model_norm) else lic_id,
                        license_risk=(
                            LicenseRisk.PROPRIETARY if self._is_hosted_model(model_norm) else lic_risk
                        ),
                        source_path=norm_path,
                        properties={"aibom:assetKind": "foundation-model"},
                    )
                root_deps.add(m_ref)
                if f"prompt:{norm_path}" in components:
                    artifact_deps.setdefault(f"prompt:{norm_path}", set()).add(m_ref)

        comp_list = [components[k] for k in sorted(components.keys())]
        root_ref = f"app:{project_name}@{project_version}"
        edges = [DependencyEdge(ref=root_ref, depends_on=tuple(sorted(root_deps)))]
        for src in sorted(artifact_deps.keys()):
            edges.append(DependencyEdge(ref=src, depends_on=tuple(sorted(artifact_deps[src]))))

        inventory = self._build_license_inventory(comp_list)
        if self.fail_on_unknown_license and inventory.unknown_components:
            raise AIBOMValidationError(
                f"Unknown license on components: {', '.join(inventory.unknown_components)}"
            )

        digest_seed = _sha256_text(f"{project_name}:{project_version}:{','.join(c.sha256 for c in comp_list)}")
        serial = f"urn:uuid:{uuid.UUID(digest_seed[:32])}"

        return AIBOMDocument(
            project_name=project_name,
            project_version=project_version,
            serial_number=serial,
            components=comp_list,
            dependencies=edges,
            license_inventory=inventory,
        )

    def _compute_artifact_hash(self, content: str) -> str:
        if content.startswith("__BINARY_SHA256__:"):
            parts = content.split(":", 2)
            if len(parts) >= 2 and len(parts[1]) == 64:
                return parts[1]
        return _sha256_text(content)

    def _detect_repo_license(self, artifacts: Dict[str, str]) -> Optional[str]:
        for path, content in artifacts.items():
            if os.path.basename(path).upper() in ("LICENSE", "LICENSE.MD", "LICENSE.TXT"):
                upper = content.upper()
                if "MIT LICENSE" in upper or "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE" in upper:
                    return "MIT"
                if "APACHE LICENSE" in upper and "2.0" in upper:
                    return "Apache-2.0"
                if "GNU GENERAL PUBLIC LICENSE" in upper:
                    return "GPL-3.0"
        return None

    def _extract_inline_license(self, content: str) -> Optional[str]:
        m = _SPDX_RE.search(content)
        if m:
            return m.group(1)
        return None

    def _try_parse_json(self, content: str) -> Optional[Any]:
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return None

    def _is_hosted_model(self, model_name: str) -> bool:
        return model_name.startswith(("gpt-", "o1", "o3", "o4", "claude-", "gemini-", "text-embedding-"))

    def _extract_from_json(
        self,
        norm_path: str,
        data: Dict[str, Any],
        file_hash: str,
        lic_id: str,
        lic_risk: LicenseRisk,
        components: Dict[str, ComponentRecord],
        root_deps: Set[str],
        artifact_deps: Dict[str, Set[str]],
    ) -> None:
        json_lic = data.get("license")
        if isinstance(json_lic, str) and json_lic.strip():
            lic_id, lic_risk = _classify_license(json_lic)

        # Config record
        cfg_ref = f"config:{norm_path}"
        components.setdefault(
            cfg_ref,
            ComponentRecord(
                bom_ref=cfg_ref,
                name=os.path.basename(norm_path),
                component_type=ComponentType.CONFIG,
                version=str(data.get("version", "1.0.0")),
                sha256=file_hash,
                license_id=lic_id,
                license_risk=lic_risk,
                source_path=norm_path,
                properties={"aibom:assetKind": "config"},
            ),
        )
        root_deps.add(cfg_ref)

        # Explicit model fields
        for key in ("model", "model_id", "base_model", "embedding_model"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                m_name = val.strip()
                m_ref = f"model:{m_name.lower()}"
                if m_ref not in components:
                    is_hosted = self._is_hosted_model(m_name.lower())
                    m_lic, m_risk = ("PROPRIETARY", LicenseRisk.PROPRIETARY) if is_hosted else (lic_id, lic_risk)
                    components[m_ref] = ComponentRecord(
                        bom_ref=m_ref,
                        name=m_name,
                        component_type=ComponentType.MODEL,
                        version="unspecified",
                        sha256=_sha256_text(m_name),
                        purl=f"pkg:ai-model/{m_name}",
                        license_id=m_lic,
                        license_risk=m_risk,
                        source_path=norm_path,
                        properties={"aibom:assetKind": key},
                    )
                root_deps.add(m_ref)
                artifact_deps.setdefault(cfg_ref, set()).add(m_ref)

        # Dataset references
        for key in ("dataset", "eval_dataset", "training_dataset"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                d_ref = f"dataset:{val.strip()}"
                if d_ref not in components:
                    components[d_ref] = ComponentRecord(
                        bom_ref=d_ref,
                        name=os.path.basename(val.strip()) or val.strip(),
                        component_type=ComponentType.DATASET,
                        version="1.0.0",
                        sha256=_sha256_text(val.strip()),
                        license_id=lic_id,
                        license_risk=lic_risk,
                        source_path=norm_path,
                        properties={"aibom:assetKind": "dataset-ref", "aibom:uri": val.strip()},
                    )
                root_deps.add(d_ref)
                artifact_deps.setdefault(cfg_ref, set()).add(d_ref)

        # MCP servers manifest
        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for s_name, s_cfg in sorted(servers.items()):
                if not isinstance(s_cfg, dict):
                    continue
                canonical = json.dumps(s_cfg, sort_keys=True, separators=(",", ":"))
                s_ref = f"mcp:{s_name}"
                transport = "http" if "url" in s_cfg else "stdio"
                components[s_ref] = ComponentRecord(
                    bom_ref=s_ref,
                    name=s_name,
                    component_type=ComponentType.MCP_SERVER,
                    version=str(s_cfg.get("version", "0.1.0")),
                    sha256=str(s_cfg.get("sha256") or _sha256_text(canonical)),
                    purl=f"pkg:mcp/{s_name}",
                    license_id=str(s_cfg.get("license", lic_id)),
                    license_risk=_classify_license(str(s_cfg.get("license", lic_id)))[1],
                    source_path=norm_path,
                    properties={
                        "aibom:assetKind": "mcp-server",
                        "aibom:transport": transport,
                        "aibom:endpoint": str(s_cfg.get("url") or s_cfg.get("command", "")),
                    },
                )
                root_deps.add(s_ref)
                artifact_deps.setdefault(cfg_ref, set()).add(s_ref)

    def _extract_requirements(
        self,
        content: str,
        lic_id: str,
        lic_risk: LicenseRisk,
        norm_path: str,
        components: Dict[str, ComponentRecord],
        root_deps: Set[str],
    ) -> None:
        for raw_line in content.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=)?\s*([A-Za-z0-9_.\-*]*)", line)
            if not m:
                continue
            pkg_name = m.group(1)
            pkg_ver = m.group(2) or "unspecified"
            ref = f"pkg:pypi/{pkg_name}@{pkg_ver}"
            components[ref] = ComponentRecord(
                bom_ref=ref,
                name=pkg_name,
                component_type=ComponentType.LIBRARY,
                version=pkg_ver,
                sha256=_sha256_text(f"{pkg_name}=={pkg_ver}"),
                purl=ref,
                license_id=lic_id,
                license_risk=lic_risk,
                source_path=norm_path,
                properties={"aibom:ecosystem": "pypi"},
            )
            root_deps.add(ref)

    def _build_license_inventory(self, components: Sequence[ComponentRecord]) -> LicenseInventory:
        by_license: Dict[str, int] = {}
        by_risk: Dict[str, int] = {}
        unknown: List[str] = []
        for comp in components:
            by_license[comp.license_id] = by_license.get(comp.license_id, 0) + 1
            rk = comp.license_risk.value
            by_risk[rk] = by_risk.get(rk, 0) + 1
            if comp.license_risk == LicenseRisk.UNKNOWN:
                unknown.append(comp.bom_ref)
        return LicenseInventory(
            total_components=len(components),
            by_license=dict(sorted(by_license.items())),
            by_risk=dict(sorted(by_risk.items())),
            unknown_components=sorted(unknown),
        )


def scan_artifacts_dict(
    artifacts: Dict[str, str],
    project_name: str = "ai-project",
    project_version: str = "0.1.0",
    fail_on_unknown_license: bool = False,
) -> AIBOMDocument:
    """Convenience wrapper to generate an AIBOMDocument from an artifact dict."""
    scanner = AIBOMScanner(fail_on_unknown_license=fail_on_unknown_license)
    return scanner.scan_artifacts(artifacts, project_name=project_name, project_version=project_version)
