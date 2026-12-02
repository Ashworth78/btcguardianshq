# Contributing to BTCGuardiansHQ

> **Status:** Signet and testnet only. Unaudited prototype. Not for real funds.

Thank you for taking the time to review, test, or improve BTCGuardiansHQ.

## Rules before opening a pull request

1. **Fake data and Signet/testnet only.** Never commit or paste real seeds, Shamir share files, passphrases, `xprv` keys, private LAN IPs, or Bitcoin Core RPC credentials anywhere in issues, commits, or PRs.
2. **Run the test suite first.** Before opening a PR, run `cd vault && npm ci && npm test` and make sure every test passes.
3. **One change per PR.** Keep pull requests small, focused, and easy to review. If your PR changes what works, update [docs/STATUS.md](docs/STATUS.md) in the same PR.
4. **Signed commits preferred.** Signed commits (`git commit -S`) are encouraged so history stays verifiable.
5. **Security issues are private.** Never report a security vulnerability in a public issue or PR. Follow [SECURITY.md](SECURITY.md) instead.

## Reviews, credit, and expectations

- **Start with [REVIEW.md](REVIEW.md)** for the current review scope and threat model.
- **Volunteer project:** Reviews and contributions are volunteer-driven. There is currently no bug bounty, no paid perks, and no promised delivery dates.
- **Credit:** Reviewers and contributors who help improve the code, tests, or docs are credited in the repo if they wish to be named.
