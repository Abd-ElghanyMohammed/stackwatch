# Stack vulnerability digest - 2026-12-10

Stack: Node.js 22.23.5, React 19.3.1, Vite 8.4.2, three.js 0.187.0, react-three-fiber 9.8.2, Framer Motion 15.0.2, Python 3.11, FastAPI 0.115.0, uvicorn 0.30.6, Jinja2 3.1.4, httpx 0.27.2, python-multipart 0.0.9, ReportLab 4.2.2, PostgreSQL 16
Window: last 120 days | 53 advisories | 1 critical | 0 actively exploited | 15 affect your version

## 1. [HIGH] python-multipart: Quadratic-time querystring parsing with semicolon separators causes CPU denial of service
- Tech: python-multipart 0.0.9
- ID: GHSA-5rvq-cxj2-64vf (CVE-2026-53539, PYSEC-2026-3036, GHSA-5rvq-cxj2-64vf)
- CVSS: 7.5
- Your version: 0.0.9 - AFFECTED
- Fixed in: 0.0.30
- Source: https://github.com/Kludex/python-multipart/security/advisories/GHSA-5rvq-cxj2-64vf

## 2. [HIGH] Python-Multipart has Arbitrary File Write via Non-Default Configuration
- Tech: python-multipart 0.0.9
- ID: GHSA-wp53-j4wj-2cfg (CVE-2026-24486, PYSEC-2026-1852, GHSA-wp53-j4wj-2cfg)
- CVSS: 8.6
- Your version: 0.0.9 - AFFECTED
- Fixed in: 0.0.22
- Source: https://github.com/Kludex/python-multipart/security/advisories/GHSA-wp53-j4wj-2cfg

## 3. [HIGH] Jinja has a sandbox breakout through malicious filenames
- Tech: Jinja2 3.1.4
- ID: GHSA-gmj6-6f8f-6699 (CVE-2024-56201, PYSEC-2026-1472, GHSA-gmj6-6f8f-6699)
- CVSS: 8.8
- Your version: 3.1.4 - AFFECTED
- Fixed in: 3.1.5
- Source: https://github.com/pallets/jinja/security/advisories/GHSA-gmj6-6f8f-6699

## 4. [HIGH] python-multipart has Denial of Service via unbounded multipart part headers
- Tech: python-multipart 0.0.9
- ID: GHSA-pp6c-gr5w-3c5g (CVE-2026-42561, PYSEC-2026-3039, GHSA-pp6c-gr5w-3c5g)
- CVSS: 7.5
- Your version: 0.0.9 - AFFECTED
- Fixed in: 0.0.27
- Source: https://github.com/Kludex/python-multipart/security/advisories/GHSA-pp6c-gr5w-3c5g

## 5. [HIGH] Jinja has a sandbox breakout through indirect reference to format method
- Tech: Jinja2 3.1.4
- ID: GHSA-q2x7-8rv6-6q7h (CVE-2024-56326, PYSEC-2026-1475, GHSA-q2x7-8rv6-6q7h)
- CVSS: 7.8
- Your version: 3.1.4 - AFFECTED
- Fixed in: 3.1.5
- Source: https://github.com/pallets/jinja/security/advisories/GHSA-q2x7-8rv6-6q7h

## 6. [HIGH] Denial of service (DoS) via deformation `multipart/form-data` boundary
- Tech: python-multipart 0.0.9
- ID: GHSA-59g5-xgcq-4qw3 (CVE-2024-53981, PYSEC-2026-1851, GHSA-59g5-xgcq-4qw3)
- CVSS: 7.5
- Your version: 0.0.9 - AFFECTED
- Fixed in: 0.0.18
- Source: https://github.com/Kludex/python-multipart/security/advisories/GHSA-59g5-xgcq-4qw3

## 7. [HIGH] FastAPI is a web framework for building APIs with Python 3.8+ based on standard Python type hints. When using form data, `python-multipart` uses a Regular Expression to parse the HTTP `Content-Type` header, including options. An attacker could send a custom-made `Content-Type` option that is very di
- Tech: python-multipart 0.0.9
- ID: PYSEC-2024-38 (CVE-2024-24762, GHSA-2jv5-9r88-3w3p, GHSA-qf9m-vfgh-m389, PYSEC-2026-1850, PYSEC-2024-38)
- CVSS: 7.5
- Your version: 0.0.9 - AFFECTED
- Fixed in: 9d34ad0ee8a0dfbbcce06f76c2d5d851085024fc, 0.109.1, 0.0.7
- Source: https://github.com/tiangolo/fastapi/security/advisories/GHSA-qf9m-vfgh-m389

## 8. [HIGH] Cross-Site Request Forgery (CSRF) in FastAPI
- Tech: FastAPI 0.115.0
- ID: GHSA-8h2j-cgx8-6xv7 (CVE-2021-32677, PYSEC-2021-100, GHSA-8h2j-cgx8-6xv7)
- CVSS: 8.2
- Your version: 0.115.0 - AFFECTED
- Fixed in: 0.65.2, fa7e3c996edf2d5482fff8f9d890ac2390dede4d
- Source: https://github.com/tiangolo/fastapi/security/advisories/GHSA-8h2j-cgx8-6xv7

## 9. [HIGH] Jinja2 sandbox escape vulnerability
- Tech: Jinja2 3.1.4
- ID: GHSA-hj2j-77xm-mc5v (CVE-2016-10745, PYSEC-2019-220, GHSA-hj2j-77xm-mc5v)
- CVSS: 7.9
- Your version: 3.1.4 - AFFECTED
- Fixed in: 2.8.1, 9b53045c34e61013dc8f09b7e52a555fa16bed16
- Source: https://nvd.nist.gov/vuln/detail/CVE-2016-10745

## 10. [CRITICAL] A Code Injection vulnerability in adk web in Google Cloud Agent Development Kit (ADK) for Python versions 2.0.0 through 2.6.0 on Python (OSS), Cloud Run, and GKE environments where pytest is installed allows an unauthent
- Tech: Python 3.11
- ID: CVE-2026-79696
- CVSS: 10
- Your version: 3.11 - not in the affected range
- Source: https://github.com/google/adk-python/commit/a16f6da3314b8dcd9925884cd6fc7fc9ffdd570d

## 11. [MEDIUM] Insecure Temporary File in Jinja2
- Tech: Jinja2 3.1.4
- ID: GHSA-fqh9-2qgg-h84h (CVE-2014-0012, PYSEC-2014-82, GHSA-fqh9-2qgg-h84h)
- CVSS: 6.2
- Your version: 3.1.4 - AFFECTED
- Fixed in: 2.7.2, acb672b6a179567632e032f547582f30fa2f4aa7, 2.7.3
- Source: https://nvd.nist.gov/vuln/detail/CVE-2014-0012

## 12. [MEDIUM] python-multipart affected by Denial of Service via large multipart preamble or epilogue data
- Tech: python-multipart 0.0.9
- ID: GHSA-mj87-hwqh-73pj (CVE-2026-40347, PYSEC-2026-3038, GHSA-mj87-hwqh-73pj)
- CVSS: 5.3
- Your version: 0.0.9 - AFFECTED
- Fixed in: 0.0.26
- Source: https://github.com/Kludex/python-multipart/security/advisories/GHSA-mj87-hwqh-73pj
