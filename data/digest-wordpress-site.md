# Stack vulnerability digest - 2026-12-10

Stack: WordPress 6.4.2, PHP 8.2.15, MySQL 8.0.35, Apache HTTP Server 2.4.58, Ubuntu 22.04
Window: last 120 days | 36 advisories | 3 critical | 0 actively exploited | 28 affect your version

## 1. [CRITICAL] Improper Privilege Management vulnerability in Apache HTTP Server's mod_ssl via SSLRequire and file-related expressions.



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-59797
- CVSS: 9.8
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 2. [CRITICAL] Use After Free vulnerability in Apache HTTP Server's mod_http2 via shared session->bbtmp re-entrancy



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-57941
- CVSS: 9.8
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 3. [CRITICAL] Use After Free vulnerability in Apache HTTP Server's mod_rewrite when using lookahead (%{LA-U:HTTP:...})



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-56154
- CVSS: 9.8
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 4. [HIGH] Concurrent Execution using Shared Resource with Improper Synchronization vulnerability in Apache HTTP Server's mod_http2 in assign_headers() can lead to RCE.

This issue affects Apache HTTP Server: from 2.4.55 through 2.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-119618
- CVSS: 8.1
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 5. [HIGH] Integer overflow in mod_dav_fs in Apache HTTP Server through 2.4.68 allows an authenticated WebDAV client with write access to crash worker processes and persistently corrupt a directory's property database via PROPPATCH
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-93546
- CVSS: 8.8
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 6. [HIGH] Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling') response smuggling vulnerability in Apache HTTP Server via mod_proxy_uwsgi and a crafted uwsgi response with Transfer-Encoding.



This iss
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-63718
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 7. [HIGH] A NULL pointer dereference in mod_xml2enc in Apache Software Foundation Apache HTTP Server before 2.4.69 on all platforms allows an untrusted backend server to cause a denial of service via a proxied response with a char
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-63686
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 8. [HIGH] Stack-based buffer overflow in mod_vhost_alias in Apache Software Foundation Apache HTTP Server through 2.4.68 on all platforms allows a remote client to cause a denial of service or potentially execute arbitrary code vi
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-63292
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 9. [HIGH] Improper validation of FTP PASV reply address in mod_proxy_ftp in Apache Software Foundation Apache HTTP Server through 2.4.68 on all platforms allows, in forward proxy configurations, an untrusted FTP server to cause th
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-63045
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 10. [HIGH] Out-of-bounds Write vulnerability in Apache HTTP Server on Windows while processing paths with 8.3 names that may grow when expanded.



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-59685
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 11. [HIGH] Out-of-bounds Write vulnerability in Apache HTTP Server's mod_charset_lite.



This issue affects Apache HTTP Server: from 2.4.0 through 2.4.68.
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-56153
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html

## 12. [HIGH] Missing authentication checks in mod_auth_digest in Apache Software Foundation Apache HTTP Server before 2.4.69 on all platforms allows an unauthenticated remote client to cause a denial of service (forced re-authenticat
- Tech: Apache HTTP Server 2.4.58
- ID: CVE-2026-48005
- CVSS: 7.5
- Your version: 2.4.58 - AFFECTED
- Source: https://httpd.apache.org/security/vulnerabilities_24.html
