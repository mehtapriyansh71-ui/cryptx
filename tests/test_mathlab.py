"""Phase 5 validation tests for Math Lab content, formulas, and academic documentation."""

from __future__ import annotations

from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent


def test_mathlab_contains_required_formulas_and_examples(client):
    """Verify /mathlab renders exact counting, combinatorics, modular, and logic content."""
    response = client.get("/mathlab")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    # Search-space calculator & worked example
    assert "208,827,064,576" in html
    assert "37.60 bits" in html
    assert "not necessarily equivalent to real-world password entropy" in html

    # Combinatorics formulas & distinction
    assert "nPr = n! / (n - r)!" in html
    assert "nCr = n! / (r!(n - r)!)" in html
    assert "3P2 = 3! / 1! = 6" in html
    assert "3C2 = 3! / (2!1!) = 3" in html
    assert "must not be used for password search space" in html

    # Caesar cipher & modular congruence
    assert "E(x) = (x + k) mod 26" in html
    assert "D(y) = (y - k) mod 26" in html
    assert "KHOOR" in html
    assert "Educational Only" in html
    assert "Reflexive:" in html
    assert "Symmetric:" in html
    assert "Transitive:" in html

    # Laws of logic model & disclaimer
    assert "D = P" in html
    assert "De Morgan" in html
    assert "not a mathematical proof of AES cryptographic security" in html


def test_about_page_aligns_with_mathlab_logic_and_combinatorics(client):
    """Verify /about reflects consistent CS35 formulas and prototype limitations."""
    response = client.get("/about")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    assert "D = P" in html
    assert "nPr = n!/(n-r)!" in html
    assert "nCr = n!/(r!(n-r)!)" in html
    assert "a &equiv; b (mod 26)" in html


def test_academic_mapping_doc_exists_with_required_sections():
    """Verify docs/academic_mapping.md contains all Phase 5 required sections."""
    doc_path = ROOT_DIR / "docs" / "academic_mapping.md"
    assert doc_path.exists()
    content = doc_path.read_text(encoding="utf-8")

    required_headings = [
        "## 1. Project Overview",
        "## 2. Discrete Mathematics Concepts Used",
        "## 3. Mathematical Definitions",
        "## 4. Important Formulas",
        "## 5. Worked Numerical Examples",
        "## 6. Application of Each Concept in CryptX",
        "## 7. Separation Between Real Cryptography and Educational Demonstrations",
        "## 8. Project Limitations",
    ]
    for heading in required_headings:
        assert heading in content

    assert "208,827,064,576" in content
    assert "KHOOR" in content
    assert "AES-256-GCM" in content
    assert "Argon2id" in content
