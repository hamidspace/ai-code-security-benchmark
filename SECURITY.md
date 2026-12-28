# Security Policy

## Reporting Vulnerabilities

If you discover a security issue in this project, please report it responsibly.

**Do not open a public issue for security vulnerabilities.**

Instead, email: mhamidlad@users.noreply.github.com with a description of the
issue, steps to reproduce, and potential impact.

You should receive a response within 48 hours.

## Scope

This policy applies only to the benchmark harness (`benchmark/`, `tests/`, and
the CI workflow) itself. It does not cover the intentionally vulnerable samples
in `benchmark/dataset/`, which exist solely for scanner evaluation. Never deploy
those samples as live services.

## Responsible Disclosure

- Provide reasonable time to address the issue before public disclosure.
- Do not access or modify data that does not belong to you.
- Do not degrade or disrupt services.

We will credit responsible reporters in release notes upon request.
