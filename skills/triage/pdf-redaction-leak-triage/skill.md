---
name: "PDF Redaction & Metadata Leak Triage"
description: "Verify offline whether redacted DFIR reports, IOC packages, or legal discovery PDFs still leak underlying text, hidden annotations, or residual document metadata before release."
---

# PDF Redaction & Metadata Leak Triage

## What this skill does

1. Guides an offline, read-only check of redacted PDF deliverables to detect fake black-box overlays where underlying selectable text remains extractable.
2. Audits residual PDF metadata (`/Info`, XMP streams, author/creator/producer fields), embedded comments/annotations (`/Annots`), and incremental update revisions that may retain unredacted PII, internal hostnames, or customer identifiers.
3. Produces a structured pass/fail triage report with remediation recommendations (without mutating the original evidence file).

## When to use

- Before sharing sanitized incident reports, threat advisories, or evidence exhibits externally with clients, regulators, or ISACs.
- Before fulfilling FOIA, GDPR DSAR, or e-discovery requests involving redacted PDF documents.
- Before indexing redacted PDFs into internal search, SIEM knowledge bases, or RAG pipelines.

## Safety / privacy notes

- Always run extraction and inspection **100% offline** — never upload incident PDFs to third-party web converters or cloud AI services.
- Do not paste recovered sensitive strings verbatim into public tickets or chat logs; report page numbers, object types, and redacted/hashed canary summaries instead.
- Treat input PDFs as untrusted files (inspect in a read-only workspace and avoid executing JavaScript/launch actions inside PDFs).

## Skill instructions

> **Role**: You are a DFIR analyst performing a pre-disclosure sanitization and redaction leak check.
>
> **Task**: Given local read-only triage outputs for `{{target_pdf}}` (and optional sensitive terms/patterns `{{canary_patterns}}`), determine whether the PDF leaks unredacted underlying text, annotations, metadata, or prior revision data.
>
> **Constraints**:
> - Never modify `{{target_pdf}}` in place.
> - If a required artifact (extracted text layer, metadata dump, or PDF stream inspection output) is missing, explicitly state what is missing and ask for it rather than assuming the file is clean.
> - Flag scope boundaries clearly: rasterized scanned pages without a text layer require visual/OCR review; encrypted or multi-filter compressed streams must be flagged for manual inspection rather than marked clean.
> - Do not echo recovered secrets or PII verbatim in the final summary; mask values and cite page/field locations.
>
> **Provided artifacts**:
> - `{{pdftotext_output}}`: Plain-text extraction output (e.g., `pdftotext -layout {{target_pdf}} -`)
> - `{{metadata_output}}`: Metadata/structure output (e.g., `pdfinfo`, `exiftool`, or `qpdf --qdf` inspection)
> - `{{optional_automated_audit}}`: Optional JSON output from a local read-only auditor (e.g., `qpdf`, `mat2 --show`, or MIT-licensed [office-pdf-local-fidelity-benchmark](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark) / [sophon-mcp](https://github.com/Sophon-LLC/sophon-mcp))
>
> **Deliverables**:
> 1. **Verdict**: `PASS (no text/metadata leaks detected within inspected scope)`, `FAIL (leak detected)`, or `INCOMPLETE (manual/OCR/decryption review required)`.
> 2. **Findings table**: Finding category (`underlying_text_under_overlay`, `metadata_field`, `annotation_comment`, `incremental_revision`, `uninspected_stream`), location (page/object/field), masked indicator, and severity.
> 3. **Remediation steps**: Concrete next steps (e.g., true redaction removing text operators + flattening/rasterizing affected pages + metadata stripping via `qpdf`/`exiftool`/`mat2`), followed by re-running the offline check.

## Workflow (optional)

- Step 1: Collect read-only local artifacts without uploading the PDF:
  - Text layer: `pdftotext -layout <file.pdf> -`
  - Metadata & annotations: `pdfinfo <file.pdf>` and `exiftool -a -u -g1 <file.pdf>`
  - Optional deterministic benchmark/MCP check: run [office-pdf-local-fidelity-benchmark](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark) fixtures or read-only [sophon-mcp](https://github.com/Sophon-LLC/sophon-mcp) `audit_pdf_redaction_leaks` offline.
- Step 2: Feed only sanitized/masked triage outputs into this skill to classify leaks, flag uninspected streams (multi-filter/encrypted/scanned), and generate a pre-disclosure sign-off checklist.
- Step 3: After remediation (true redaction + metadata scrub), re-run Step 1 to verify zero residual leaks.

## Compatibility notes

- Claude Skills: store the instructions in the skill file; keep YAML metadata.
- OpenAI/Codex Skills: use the "Skill instructions" section as the skill instructions.
