"""Coherencia de la documentación: sin emojis, guías espejo, claves completas y enlaces vivos."""

import re
import unicodedata
from pathlib import Path

import pytest
from pydantic import BaseModel

from netpresence.config import AppConfig, DeviceConfig

ROOT = Path(__file__).resolve().parents[1]
GUIDE_ES = ROOT / "docs" / "guia-de-uso.md"
GUIDE_EN = ROOT / "docs" / "user-guide.md"
DOCUMENTS = (ROOT / "README.md", GUIDE_ES, GUIDE_EN)

# Se permiten únicamente signos de apertura españoles fuera de ASCII y letras Unicode.
_ALLOWED_NON_LETTERS = frozenset("¿¡")
_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
_SECTION_NUMBER_RE = re.compile(r"^#{2,3} (\d+(?:\.\d+)?)[. ]", re.MULTILINE)
_FENCE_RE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _github_anchor(heading: str) -> str:
    """Reproduce el ancla que GitHub genera para un encabezado Markdown."""
    text = heading.strip().lower().replace("`", "")
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    """Extrae las anclas de encabezados ignorando líneas `#` dentro de bloques de código."""
    text = _FENCE_RE.sub("", _read(path))
    return {_github_anchor(match.group(2)) for match in _HEADING_RE.finditer(text)}


def _config_keys() -> list[str]:
    """Todas las claves de config.yaml en notación `seccion.clave` y `devices[].clave`."""
    keys: list[str] = []
    for section, field in AppConfig.model_fields.items():
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            keys.extend(f"{section}.{name}" for name in annotation.model_fields)
    keys.extend(f"devices[].{name}" for name in DeviceConfig.model_fields)
    return keys


@pytest.mark.parametrize("path", DOCUMENTS, ids=lambda path: path.name)
def test_documents_contain_no_emojis_or_pictographs(path: Path) -> None:
    """La documentación solo usa ASCII y letras: ningún emoji, pictograma ni selector."""
    offenders = sorted(
        {
            f"U+{ord(char):04X}"
            for char in _read(path)
            if ord(char) >= 0x80
            and char not in _ALLOWED_NON_LETTERS
            and not unicodedata.category(char).startswith("L")
        }
    )
    assert offenders == []


@pytest.mark.parametrize("guide", (GUIDE_ES, GUIDE_EN), ids=lambda path: path.name)
def test_guides_document_every_config_key(guide: Path) -> None:
    """Cada clave aceptada por `AppConfig` aparece documentada en ambas guías."""
    text = _read(guide)
    missing = [key for key in _config_keys() if f"`{key}`" not in text]
    assert missing == []


def test_guides_are_mirrored_section_by_section() -> None:
    """Las guías en español e inglés tienen exactamente las mismas secciones numeradas."""
    sections_es = _SECTION_NUMBER_RE.findall(_FENCE_RE.sub("", _read(GUIDE_ES)))
    sections_en = _SECTION_NUMBER_RE.findall(_FENCE_RE.sub("", _read(GUIDE_EN)))
    assert len(sections_es) > 40
    assert sections_es == sections_en


@pytest.mark.parametrize("path", DOCUMENTS, ids=lambda path: path.name)
def test_relative_links_and_anchors_resolve(path: Path) -> None:
    """Los enlaces relativos apuntan a archivos existentes y sus anclas a encabezados reales."""
    broken: list[str] = []
    for target in _LINK_RE.findall(_FENCE_RE.sub("", _read(path))):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, anchor = target.partition("#")
        linked = (path.parent / file_part).resolve() if file_part else path
        if not linked.exists():
            broken.append(target)
            continue
        if anchor and linked.suffix == ".md" and anchor not in _anchors(linked):
            broken.append(target)
    assert broken == []
