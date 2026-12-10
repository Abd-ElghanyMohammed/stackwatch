# Stack vulnerability digest - 2026-12-10

Stack: PHP 8.2.15, Laravel 10.43.0, MySQL 8.0.35, nginx 1.24.0, Ubuntu 22.04
Window: last 120 days | 29 advisories | 2 critical | 0 actively exploited | 10 affect your version

## 1. [HIGH] Laravel: Numeric validation can exhaust resources via extreme exponent input
- Tech: Laravel 10.43.0
- ID: GHSA-c25c-x5r7-2v5m (CVE-2026-142610)
- CVSS: 7.5
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.74.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-c25c-x5r7-2v5m

## 2. [MEDIUM] Laravel: Sanctum guard can resolve the lowest-ID user when evaluated inside an eager-loaded Eloquent relation definition
- Tech: Laravel 10.43.0
- ID: GHSA-vfxr-r8f8-gfmp (CVE-2026-142636)
- CVSS: 6.8
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.73.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-vfxr-r8f8-gfmp

## 3. [MEDIUM] Laravel: `in` / `Rule::in` validation rule bypass via loose comparison
- Tech: Laravel 10.43.0
- ID: GHSA-h2hg-mfj4-rg7q (CVE-2026-142649)
- CVSS: 5.3
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.67.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-h2hg-mfj4-rg7q

## 4. [MEDIUM] Laravel: Unbounded $ref chain resolution in Illuminate\JsonSchema\Deserializer allows denial of service
- Tech: Laravel 10.43.0
- ID: GHSA-cgwv-q695-mj8g (CVE-2026-142623)
- CVSS: 5.3
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.73.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-cgwv-q695-mj8g

## 5. [MEDIUM] Laravel: Denial of service in email validation via oversized Unicode domains
- Tech: Laravel 10.43.0
- ID: GHSA-cvfq-f547-rv2g (CVE-2026-142625)
- CVSS: 5.3
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.72.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-cvfq-f547-rv2g

## 6. [MEDIUM] Laravel: Temporary signed URL expiration bypass
- Tech: Laravel 10.43.0
- ID: GHSA-v5ch-g375-82r6 (CVE-2026-142645)
- CVSS: 4.8
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.72.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-v5ch-g375-82r6

## 7. [MEDIUM] Laravel: Temporary signed URL expiration bypass via unencoded numeric-keyed route parameters
- Tech: Laravel 10.43.0
- ID: GHSA-6rv8-qj5v-p8ch (CVE-2026-142647)
- CVSS: 4.8
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.72.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-6rv8-qj5v-p8ch

## 8. [CRITICAL] NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_core_module module
- Tech: nginx 1.24.0
- ID: CVE-2026-97205
- CVSS: 9.2
- Your version: 1.24.0 - check manually
- Source: https://my.f5.com/manage/s/article/K000162608

## 9. [CRITICAL] Laravel TokenGuard authentication bypass through non-string API credentials
- Tech: Laravel 10.43.0
- ID: GHSA-f9x3-7vq9-cph6 (CVE-2026-114509)
- Your version: 10.43.0 - not in the affected range
- Fixed in: 13.27.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-f9x3-7vq9-cph6

## 10. [HIGH] Laravel: Denial of service via crafted JSON request body
- Tech: Laravel 10.43.0
- ID: GHSA-8h64-cpq2-9h2g (CVE-2026-142612)
- CVSS: 7.5
- Your version: 10.43.0 - not in the affected range
- Fixed in: 13.38.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-8h64-cpq2-9h2g

## 11. [LOW] Laravel: Cross-Origin Auth Token Leakage Through Broadcasting JSONP Callback
- Tech: Laravel 10.43.0
- ID: GHSA-ww2c-pqp9-rvrq (CVE-2026-142622)
- CVSS: 3.1
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.53.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-ww2c-pqp9-rvrq

## 12. [LOW] Laravel: Task Output Injection - Concurrency Process
- Tech: Laravel 10.43.0
- ID: GHSA-63hm-g96r-2m2q (CVE-2026-128083)
- Your version: 10.43.0 - AFFECTED
- Fixed in: 12.71.0
- Source: https://github.com/laravel/framework/security/advisories/GHSA-63hm-g96r-2m2q
