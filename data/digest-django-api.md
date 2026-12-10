# Stack vulnerability digest - 2026-12-10

Stack: Python 3.11.8, Django 4.2.10, Django REST Framework 3.14.0, PostgreSQL 16.1, Redis 7.2.4, nginx 1.24.0
Window: last 120 days | 93 advisories | 9 critical | 0 actively exploited | 59 affect your version

## 1. [CRITICAL] Django vulnerable to privilege abuse in GenericInlineModelAdmin
- Tech: Django 4.2.10
- ID: GHSA-pwjp-ccjc-ghwg (BIT-django-2026-4277, CVE-2026-4277, PYSEC-2026-52, GHSA-pwjp-ccjc-ghwg)
- CVSS: 9.8
- Your version: 4.2.10 - AFFECTED
- Fixed in: 6.0.4, 4.2.30, 5.2.13
- Source: https://nvd.nist.gov/vuln/detail/CVE-2026-4277

## 2. [CRITICAL] Django vulnerable to SQL injection in column aliases
- Tech: Django 4.2.10
- ID: GHSA-hpr9-3m2g-3j9p (BIT-django-2025-59681, CVE-2025-59681, PYSEC-2025-106, GHSA-hpr9-3m2g-3j9p)
- CVSS: 9.8
- Your version: 4.2.10 - AFFECTED
- Fixed in: 4.2.25, 5.1.13, 5.2.7
- Source: https://nvd.nist.gov/vuln/detail/CVE-2025-59681

## 3. [CRITICAL] Django SQL injection in HasKey(lhs, rhs) on Oracle
- Tech: Django 4.2.10
- ID: GHSA-m9g8-fxxm-xg86 (BIT-django-2024-53908, CVE-2024-53908, PYSEC-2024-157, GHSA-m9g8-fxxm-xg86)
- CVSS: 9.8
- Your version: 4.2.10 - AFFECTED
- Fixed in: 5.0.10, 5.1.4, 4.2.17
- Source: https://nvd.nist.gov/vuln/detail/CVE-2024-53908

## 4. [CRITICAL] SQL injection in Django
- Tech: Django 4.2.10
- ID: GHSA-hmr4-m2h5-33qx (BIT-django-2020-7471, CVE-2020-7471, PYSEC-2020-35, GHSA-hmr4-m2h5-33qx)
- CVSS: 9.8
- Your version: 4.2.10 - AFFECTED
- Fixed in: 1.11.28, eb31d845323618d688ad429479c6dda973056136, 2.2.10
- Source: https://nvd.nist.gov/vuln/detail/CVE-2020-7471

## 5. [CRITICAL] Django vulnerable to SQL injection via _connector keyword argument in QuerySet and Q objects.
- Tech: Django 4.2.10
- ID: GHSA-frmv-pr5f-9mcr (BIT-django-2025-64459, CVE-2025-64459, PYSEC-2025-108, GHSA-frmv-pr5f-9mcr)
- CVSS: 9.1
- Your version: 4.2.10 - AFFECTED
- Fixed in: 5.2.8, 4.2.26, 5.1.14
- Source: https://nvd.nist.gov/vuln/detail/CVE-2025-64459

## 6. [CRITICAL] Django SQL injection vulnerability
- Tech: Django 4.2.10
- ID: GHSA-pv4p-cwwg-4rph (BIT-django-2024-42005, CVE-2024-42005, PYSEC-2024-70, GHSA-pv4p-cwwg-4rph)
- CVSS: 9.1
- Your version: 4.2.10 - AFFECTED
- Fixed in: 5.0.8, 4.2.15
- Source: https://nvd.nist.gov/vuln/detail/CVE-2024-42005

## 7. [HIGH] Django REST framework: Accept header with many large quoted parameters burns ~19s of CPU per request in content negotiation
- Tech: Django REST Framework 3.14.0
- ID: GHSA-33wh-fxxf-88vv (CVE-2026-114138)
- CVSS: 7.5
- Your version: 3.14.0 - AFFECTED
- Fixed in: 3.18.2
- Source: https://github.com/encode/django-rest-framework/security/advisories/GHSA-33wh-fxxf-88vv

## 8. [HIGH] Django REST framework: JSONParser applies an attacker-named codec to the request stream
- Tech: Django REST Framework 3.14.0
- ID: GHSA-3547-9m27-7rxg (CVE-2026-114136)
- CVSS: 7.5
- Your version: 3.14.0 - AFFECTED
- Fixed in: 3.18.2
- Source: https://github.com/encode/django-rest-framework/security/advisories/GHSA-3547-9m27-7rxg

## 9. [HIGH] Django REST framework: TokenProxy.delete() reports success and revokes nothing
- Tech: Django REST Framework 3.14.0
- ID: GHSA-xw6w-gcfp-cf8m (CVE-2026-114137)
- CVSS: 7.4
- Your version: 3.14.0 - AFFECTED
- Fixed in: 3.18.2
- Source: https://github.com/encode/django-rest-framework/security/advisories/GHSA-xw6w-gcfp-cf8m

## 10. [HIGH] Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing
- Tech: Django 4.2.10
- ID: GHSA-wvqv-fj8w-qmhm (BIT-django-2026-15307, CVE-2026-15307, PYSEC-2026-4035, GHSA-wvqv-fj8w-qmhm)
- CVSS: 8.8
- Your version: 4.2.10 - AFFECTED
- Fixed in: 5.2.17, 6.0.8
- Source: https://nvd.nist.gov/vuln/detail/CVE-2026-15307

## 11. [HIGH] Django vulnerable to ASGI header spoofing via underscore/hyphen conflation
- Tech: Django 4.2.10
- ID: GHSA-mvfq-ggxm-9mc5 (BIT-django-2026-3902, CVE-2026-3902, PYSEC-2026-51, GHSA-mvfq-ggxm-9mc5)
- CVSS: 7.5
- Your version: 4.2.10 - AFFECTED
- Fixed in: 6.0.4, 4.2.30, 5.2.13
- Source: https://nvd.nist.gov/vuln/detail/CVE-2026-3902

## 12. [HIGH] Django: SGI requests with a missing or understated `Content-Length` header could bypass the `DATA_UPLOAD_MAX_MEMORY_SIZE` limit
- Tech: Django 4.2.10
- ID: GHSA-933h-hp56-hf7m (BIT-django-2026-33034, CVE-2026-33034, PYSEC-2026-49, GHSA-933h-hp56-hf7m)
- CVSS: 7.5
- Your version: 4.2.10 - AFFECTED
- Fixed in: 6.0.4, 4.2.30, 5.2.13
- Source: https://nvd.nist.gov/vuln/detail/CVE-2026-33034
