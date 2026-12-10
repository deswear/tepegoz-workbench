<div align="center">

# 🏢 TEPEGÖZ Workbench

**Zero-dependency, local-first corporate compliance (KYC / AIDD) and OSINT platform.**

Sıfır dış bağımlılıklı, yerel öncelikli kurumsal uyum (5549 S.K. / MASAK / FATF) ve dijital iz (OSINT) istihbarat platformu.

[![Node.js >= 22](https://img.shields.io/badge/Node.js-%E2%89%A5%2022.0.0-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Dependencies: 0](https://img.shields.io/badge/npm%20dependencies-0-0ea5e9?style=flat-square)](./package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](./LICENSE)
[![CI](https://github.com/deswear/tepegoz-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/deswear/tepegoz-workbench/actions/workflows/ci.yml)
[![CSP](https://img.shields.io/badge/CSP-Strict%20SHA--256%20(Zero%20unsafe--inline)-6366f1?style=flat-square)](./SECURITY.md)

</div>

TEPEGÖZ v7 runs **without installing a single external `npm` package** and is built for financial institutions, compliance officers (Law No. 5549), audit teams and open-source researchers.

> [!IMPORTANT]
> **Disclaimer:** TEPEGÖZ is an internal analytics support and pre-check platform only; it does not replace a legal opinion, a decision by a competent authority, or an official MASAK Suspicious Transaction Report (STR). All outputs are subject to final approval by the compliance officer / senior management.

## ✨ Why TEPEGÖZ?

- **Zero supply-chain risk:** no `node_modules`; runs only on Node.js `>=22` core modules.
- **Turkish law + international standards mapping:** every requested document and risk rule is tied both to Turkish statutes (5549, MASAK Measures Regulation, 6102 TCC, 6362-7518 Capital Markets Law, 6415-7262, 6677, 2872 Environment Law) and to **FATF Recommendations 7–25**.
- **Interactive compliance desk:** one search bar for company, person, IBAN, LEI, tax ID, national ID, crypto wallet, SWIFT MT103 / ISO 20022 `pacs.008`, multiple documents (PDF, DOCX, image OCR) or domain/IP/CVE analysis; results appear in **Findings & Risk · Requested Documents · Ownership Chart · One Page** tabs.
- **Strict security architecture:** zero `innerHTML`, zero `'unsafe-inline'`, runtime `sha256` CSP, SSRF firewall, DNS-rebinding / Origin shield, symlink-protected atomic JSON storage and a Windows DPAPI secret vault.

## 🗺️ Architecture

```mermaid
flowchart LR
  User["Browser / MCP client"] --> Router["HTTP router (SHA-256 CSP & SSRF shield)"]
  Router --> Kyc["/kyc · Corporate compliance (4546)"]
  Router --> Osint["/osint · Digital footprint (4547)"]
  Router --> Showcase["ARGUS_DEMO_MODE=1 · Security showcase"]
  Mcp["MCP 2024-11-05 (stdio JSON-RPC 2.0)"] --> Kyc
```

Details: [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md).

## 🚀 Quick start

**Requirements:** Node.js `>= 22.0.0` (no `npm install` needed).
Optional: Windows 10/11 built-in WinRT OCR for image documents and DPAPI for key encryption; Python 3.12 (`reportlab`, `Pillow`, `imagehash`) for binary PDF export and EXIF/pHash image forensics.

```bash
# Combined UI (/, /kyc, /osint, /tepegoz)
npm start

# Separate specialist servers
npm run start:kyc     # http://127.0.0.1:4546
npm run start:osint   # http://127.0.0.1:4547
```

### Docker

```bash
docker build -t tepegoz:7.0.0 .
docker run --rm -p 4546:4546 -v tepegoz_data:/app/data tepegoz:7.0.0
```

For a public read-only security showcase add `-e ARGUS_DEMO_MODE=1 -e ARGUS_LAN=1` (see [render.yaml](./render.yaml) and [.env.example](./.env.example)).

### MCP 2024-11-05 client (12 tools)

```json
{
  "mcpServers": {
    "tepegoz": {
      "command": "node",
      "args": ["src/mcp/tepegoz-mcp.js"],
      "cwd": "/path/to/tepegoz"
    }
  }
}
```

## 🧪 Quality gates

```bash
npm run check   # syntax check of all .js files
npm test        # unit tests (54 test suites)
npm run eval    # offline compliance accuracy gate (F1 >= 0.90, FPR <= 0.15)
npm run e2e     # 4-tier E2E suite (features, security, auth/SSE, lifecycle)
npm run verify  # runs all 4 gates in order
```

## 📚 Docs

- [ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- [SECURITY.md](./SECURITY.md)
- [CONTRIBUTING.md](./CONTRIBUTING.md)
- [CHANGELOG.md](./CHANGELOG.md)

## 🧰 Tech stack

Node.js `>=22` (built-ins only) · MCP 2024-11-05 (stdio) · Docker · Windows DPAPI · optional Python 3.12 workers (reportlab, Pillow, imagehash)

## 📄 License

[MIT](./LICENSE)
