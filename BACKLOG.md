# Biometric backlog

## BIO-ENC — Standalone encrypted protocol compatibility

| ID | Scope | Status |
| --- | --- | --- |
| BIO-ENC-01 | Per-device protocol/key/serial/transport/timeout settings | Implemented; UAT pending |
| BIO-ENC-02 | Encrypted reader adapter, exact response 6001 | Implemented; authorized backend and UAT pending |
| BIO-ENC-03 | Auto detection with legacy compatibility and fail-closed errors | Implemented; hardware regression pending |
| BIO-ENC-04 | Test connection, diagnostic CLI and detected protocol | Implemented; UAT pending |
| BIO-ENC-05 | Read attendance without disabling access terminal | Implemented; K40 live regression pending |
| BIO-ENC-06 | Masked key and encrypted-at-rest storage | Implemented; deployment secret/ACL review pending |
| BIO-ENC-07 | Regression tests and CI | Implemented; live hardware and ERPNext UAT pending |
| BIO-ENC-08 | Dependency installation, setup and onboarding docs | Implemented; authorized deployment pending |

Do not distribute the experimental upstream backend without its author's
permission. No upstream source is bundled in this repository. Release gate:
authorized backend, CI pass, physical K40 and MB360 application test,
repeat sync/deduplication and ERPNext staging/direct verification.
