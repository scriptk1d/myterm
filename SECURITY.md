# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.3.x` | Yes |
| `< 2.3.0` | No (please upgrade to the latest release) |

## Security Scope

We take security seriously across all `myterm` and `mydeskd` components, including:

- Cryptographic primitives and pipelines (`pkg/cryptolab`, `pkg/vault`, `pkg/keepass`, `pkg/keyring`, `pkg/memguard`, `pkg/dataprotect`)
- End-to-end encrypted remote desktop and NAT relay protocols (`pkg/mydesk`, `mydesk-c/`)
- SSH key handling, `SSH_AUTH_SOCK` agent forwarding, and known-hosts verification (`pkg/sshagent`, `pkg/sshkeys`, `pkg/knownhosts`)
- Web sharing, temporary HTTP file sharing, and Cloudflare tunnel supervision (`pkg/httpfileshare`, `pkg/webshare`, `pkg/cftunnel`)
- Archive extraction, VFS path confinement, and subprocess invocation (`pkg/vfsops`, `pkg/sysfallback`)

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately via GitHub Security Advisories:

- **[Open a Private Security Advisory](https://github.com/scriptk1d/myterm/security/advisories/new)**

Include as much detail as possible:

1. Affected component/package and `myterm` / `mydeskd` version.
2. Reproduction steps or proof-of-concept.
3. Impact assessment and suggested remediation (if any).

We will acknowledge receipt promptly and coordinate a fix and advisory timeline before public disclosure.
