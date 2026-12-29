# Trivy SBOM GitOps Triage Pipeline (`trivy-sbom-gitops-pipeline`)

[![SBOM [![SBOM & Security Pipeline](https://github.com)](https://github.com) Security Pipeline](https://github.com)](https://github.com)

Automated supply-chain vulnerability triage pipeline that generates **CycloneDX 1.5 SBOMs**, scans container images and packages with **Trivy**, deterministically filters actionable **Critical/High CVEs** with upstream fixes, and produces GitOps-ready remediation manifests.

## Pipeline Flow

```mermaid
flowchart LR
    Target["Container Image / Filesystem"] --> TrivySBOM["Trivy CycloneDX<br/>SBOM Generator"]
    TrivySBOM --> SBOM[("sbom.cdx.json")]
    SBOM --> TrivyScan["Trivy Vulnerability<br/>Scanner"]
    TrivyScan --> RawJSON[("trivy-results.json")]
    RawJSON --> Triage["triage_cves.py<br/>(Filter Critical/High + Fix Available)"]
    Triage --> Report["Actionable Remediation JSON<br/>& GitOps PR Summary"]
```

## Key Features
- **SBOM-First Scanning:** Separates inventory generation (`cyclonedx`) from vulnerability evaluation so SBOM artifacts can be archived and re-scanned without rebuilding images.
- **Noise Reduction (`scripts/triage_cves.py`):** Filters out unfixable or informational noise (`--ignore-unfixed`), deduplicates package findings, and ranks Critical/High CVEs with pinned target versions.
- **GitHub Security Integration:** Emits native SARIF reports alongside structured JSON triage summaries for human-gated pull requests.
