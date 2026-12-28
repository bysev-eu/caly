<p align="center">
  <img src="docs/banniere.png" alt="caly" width="100%">
</p>

<p align="center">
  <b>Security auditing for your domain, your website and your code, from your own machine.</b><br>
  A command-line tool written in Go. Free and open source.
</p>

> [!IMPORTANT]
> Only audit what you own, or what you have written permission to test.

## What Caly checks

| Area | Checks |
|---|---|
| Domain | SPF, DKIM, DMARC, CAA, TLS, subdomains, ports |
| Website | HTTP headers, HTTPS, exposed files, forms, OpenAPI |
| Source code | Leaked secrets, static analysis through Semgrep, Trivy and Gitleaks (install them separately) |

Redirects to another host are not followed (except between `example.com` and `www.example.com`).

## Installation

You need Git and Go 1.26 or later.

```sh
git clone https://github.com/bysev-eu/caly
cd caly
go build -o caly ./cmd/caly
```

On Windows, use `go build -o caly.exe ./cmd/caly`, then replace `./caly` with `.\caly.exe`.

## Usage

```sh
./caly list                                          # list the 14 modules
./caly run https://example.com --all                 # full audit
./caly run https://example.com --all --expand-subdomains
./caly run . -m repo_secrets,local_sast              # audit the code in this folder
./caly diff --latest example.com                     # what changed since last run
./caly view                                          # browse history in your browser
```

Each audit is saved in `report/` as JSON, HTML, PDF and SARIF. Reports may contain sensitive information, so don't publish them.

## License

[MIT](LICENSE)
