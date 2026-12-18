# Engineering overview

## Purpose

This document gives reviewers a concise map of the Civellara application repository and explains what its existing tests do and do not establish.

## Repository map

- `index.html`, `login.html`, `register.html`, and other HTML files: browser-facing application pages.
- `style.css`: shared application styling.
- `script.js` and feature-specific JavaScript files: browser-side interactions and workflows.
- `server.js`: Node.js/Express API entry point.
- `worker.js`: Cloudflare Worker implementation.
- `tests/`: Node.js regression tests.

## Backend request flow

The Express API loads configuration from the environment, validates Firebase ID tokens on the protected AI-generation endpoint, applies a per-user in-memory generation limit, and calls the configured Google Gemini model. The API also exposes a health endpoint.

The Cloudflare Worker contains additional marketplace and account-control logic. Review the Worker source and its tests together when changing those workflows.

## Security-sensitive areas

The repository includes regression checks for:

- Firebase token verification on protected AI functionality.
- Owner/admin role boundaries and server-side admin pause controls.
- Marketplace review actions and authorization checks.
- Redaction of contact details from public property data and AI-related text.
- Sanitization of AI prompts and output handling.

These checks are useful safeguards, but they do not prove the deployed system is secure. Production security still requires independent review of deployed Worker routes, Firebase rules, environment configuration, payment webhooks, access-control behavior, and abuse/rate-limit handling.

## Test commands and coverage

Run:

```bash
npm test
```

The package script invokes Node's built-in test runner over `tests/*.test.cjs`.

Current suites:

1. `marketplace-workflow.test.cjs`
2. `owner-hierarchy.test.cjs`
3. `security-regression.test.cjs`

The current tests include source-level assertions. They should not be described as full integration or end-to-end tests. A future improvement is to add isolated unit tests for extracted business logic, API integration tests with mocked external services, and browser-based end-to-end tests.

## Known technology boundaries

The current frontend is built with HTML, CSS, and JavaScript. The repository's package manifest does not declare React or TypeScript. The API uses Node.js and Express. Do not describe this project as a React or TypeScript application.

## Safe contribution practices

- Keep secrets and service-account files out of Git.
- Use environment variables for deployment-specific configuration.
- Avoid testing live payment flows with real funds unless explicitly intended.
- Add or update regression tests when changing role, contact-privacy, or payment-sensitive behavior.
- Verify both the code and the deployed service after production changes.
