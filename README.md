# Civellara

Civellara is a global marketplace connecting people with property, websites, companies and business opportunities, supported by AI-assisted discovery and trust-focused workflows.

- **Live application:** https://etidoz1.github.io/Agentcopilot-html/
- **Repository:** https://github.com/etidoz1/Agentcopilot-html

## Project overview

The application combines a browser-based interface with authentication, API services, marketplace workflows, AI-assisted features, and payment-related functionality.

The codebase is a conventional HTML/CSS/JavaScript frontend rather than a React or TypeScript application. The backend entry point is a Node.js application using Express.

## Technology

| Area | Technologies |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend API | Node.js, Express.js |
| Authentication | Firebase Authentication; backend verifies Firebase ID tokens |
| Cloud functionality | Cloudflare Worker |
| AI integration | Google Gemini API |
| Payments | Paystack integration |
| Automated tests | Node.js built-in test runner |

The dependency manifest currently lists Express, CORS, and dotenv as backend dependencies. Firebase client functionality is loaded by the browser application.

## Main application areas

The repository contains pages and scripts for:

- Public landing, registration, login, and email verification
- User dashboards and profile management
- Property discovery and marketplace listings
- Leads, enquiries, and support workflows
- Administration and owner-level controls
- AI tools
- Payment and subscription-related flows

Some areas are actively evolving. The live application and source repository should be treated as the source of truth for current behavior.

## Run the API locally

Requirements: a supported Node.js version and the required service credentials.

1. Clone the repository.
2. Install dependencies with `npm install`.
3. Configure the environment variables required by the backend in a local `.env` file. Never commit API keys, private keys, service-account credentials, or payment secrets.
4. Start the API with `npm start`.

The backend reads configuration such as `GEMINI_API_KEY`, `GEMINI_MODEL`, `PORT`, and `ALLOWED_ORIGIN`. Actual deployment also depends on the configured Firebase and Cloudflare services.

## Run the automated tests

```bash
npm test
```

The current test files are:

- `tests/marketplace-workflow.test.cjs`
- `tests/owner-hierarchy.test.cjs`
- `tests/security-regression.test.cjs`

These include source-level regression checks for marketplace review and enquiry workflows, owner/admin role controls, contact-data redaction, AI request handling, and related safeguards. They are not a substitute for full browser-based end-to-end, live payment, or production security testing.

## Architecture notes

- Browser pages and scripts provide the user interface.
- The Express service provides backend API functionality and verifies Firebase ID tokens for protected AI generation.
- Cloudflare Worker code supports marketplace and related server-side workflows.
- External AI and payment providers are integrated through server-side configuration.

See [docs/engineering-overview.md](docs/engineering-overview.md) for a concise architecture and verification guide.

## Development approach

This is an actively developed product project. Work has included product requirements, user-flow planning, AI-assisted implementation, code review, functional checks, bug reproduction, regression-test maintenance, and iterative improvements. AI tools have been used as development support; this repository should not be interpreted as a claim that every line was independently authored without assistance.
