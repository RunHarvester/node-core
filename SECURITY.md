# Security policy

RunHarvester Node carries traffic through its owner's internet connection, so we treat security reports as our first
priority.

## Supported versions

Only the latest release receives security fixes. The apps update themselves (or through their store), so the fix
reaches everyone who keeps updates on.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Anything older | No: update first, then check whether the problem is still there |

## Report a vulnerability

Do not open a public issue, discussion or pull request for a security problem.

- **Preferred:** GitHub private vulnerability reporting, the **Report a vulnerability** button on the
  [Security tab](https://github.com/RunHarvester/node-core/security/advisories/new) of this repository.
- **Or e-mail** security@runharvester.com.

Please include the affected component and version, the platform, steps to reproduce or a proof of concept, and the
impact as you understand it. Leave out real account e-mails, tokens and IP addresses; describe them instead.

## What happens next

1. We aim to acknowledge the report within 3 business days.
2. We confirm the problem, agree on a fix date with you, and keep you posted until it ships.
3. We publish a GitHub security advisory with the fixed version and credit you, unless you prefer to stay anonymous.

There is no bug bounty programme.

## Scope

In scope: the code in this repository and the release artifacts built from it (installers, packages, firmware
images), including the update manifest check, the tunnel handshake and the address policy that keeps the node away
from private networks.

Out of scope here (but still welcome at security@runharvester.com): the RunHarvester website, API and gateway.

Expected behaviour, not a vulnerability: a modified client can misreport its own statistics, version or settings. The
server does not trust any of them: traffic is counted, limits are enforced and access is checked on the server side.

## Safe harbour

We will not take legal action against research done in good faith that respects this policy: test only against your
own accounts and devices, do not access other people's data or traffic, and give us reasonable time to fix the problem
before you publish it.
