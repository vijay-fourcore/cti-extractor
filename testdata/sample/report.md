# Sample Threat Report (eval fixture)

The actor APT-Demo delivered a loader via a phishing email. The loader
(SHA256 `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`)
was hosted on `payload.evil-demo.example` and beaconed to the C2 at
`185.10.10.10` over HTTPS.

A second-stage implant (SHA256
`bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`)
performed process injection into `explorer.exe` and exfiltrated data to
`exfil.evil-demo.example`.

The legitimate site `microsoft.com` is mentioned only as a reference and is
not attacker infrastructure.
