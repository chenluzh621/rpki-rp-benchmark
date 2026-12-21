# RP Information and Test Environment

## Test Environment

- Operating system: Ubuntu 26.04.1 LTS
- Architecture: x86-64

## RP Implementations

| Implementation | Version |
| --- | --- |
| FORT | 1.7.0 experimental |
| Routinator | 0.16.1 |
| rpki-client | 9.9 |
| rpki-prover | v0.11.0 |

## Relevant Test Configuration

- **Trust anchor:** Each RP used only the Trust Anchor Locator (TAL) generated for the test case. The TAL listed HTTPS and rsync URIs for `ta.cer`.
- **Repository retrieval:** Rapport served each test repository locally over both protocols. `<test>` denotes the test case name.
  - RRDP notification URL: `https://localhost:8443/<test>/notification.xml`
  - rsync base URI: `rsync://localhost:8873/rpki/<test>/`
