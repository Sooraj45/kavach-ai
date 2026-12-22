# KAVACH AI

**Verify before you trust. Protect before you pay.**

KAVACH AI is a digital trust workspace for Craftathon. It helps people inspect suspicious messages, screenshots, URLs, QR codes, payment requests, documents, and voice transcripts. Each assessment surfaces what triggered the result and what the user can verify independently. Users can explicitly share a summary with a trusted guardian.

## Run the app

Requires Node.js 22.13+ and npm. Node.js 24 LTS is the recommended runtime.

```sh
npm ci
npm run build
npm start
```

Open [the local workspace](http://127.0.0.1:8787). The app starts in guest mode. The scanner examples, QR image, and synthetic WAV are fictional. Registration supports Individual User and Family Guardian accounts.

For development, run `npm run api` and `npm run dev` in separate terminals. Open the Vite URL shown in the terminal. The development proxy uses port 8787 for the API.

For integrations, copy `.env.example` to `.env`. The server loads it on startup.

| Variable | Behavior |
| --- | --- |
| OPENAI_API_KEY | Enables opt-in generated explanations and consented audio transcription. Explanation prompts contain fixed rule findings and the rule-derived risk label. Transcription sends the chosen recording to OpenAI. |
| OPENAI_MODEL | Model for generated explanations. Defaults to gpt-4.1-mini. |
| ADMIN_EMAIL and ADMIN_PASSWORD | Provision an admin on startup. Keep these private. For a persistent administrator, settings on startup reapply the configured password. |
| TRUST_API_KEY | Enables the bearer-authenticated business endpoint. Use a random secret of at least 32 characters. |
| HOST, PORT and DB_PATH | Listener address, port and persistent SQLite path. The default listener binds to loopback. |
| NODE_ENV and TRUST_PROXY | Use production mode behind HTTPS. Use TRUST_PROXY=1 only for a single trusted reverse proxy with the app port isolated from direct public traffic. |

Browser QR and PDF processing use bundled libraries. Screenshot OCR runs in the browser using English recognition with locally served Tesseract runtime assets. Scanned PDF pages without a text layer can be processed by uploading a screenshot of the page. Regional Assistant locally matches questions to reviewed topic text in English, Hindi, Marathi and Kannada. When enabled, users can opt in to OpenAI topic matching, which sends their question after basic identifier masking and returns a topic from a fixed allowlist. Browser audio playback depends on installed device voices. Audio workflow accepts a transcript directly when the transcription service is unavailable. [OpenAI Chat API](https://developers.openai.com/api/reference/resources/chat) · [OpenAI transcription API](https://developers.openai.com/api/reference/resources/audio/subresources/transcriptions/methods/create)

## Architecture

```mermaid
flowchart LR
    A["React trust workspace"] -->|"Message or extracted text"| B["Express scanner API"]
    F["Browser QR, OCR and PDF readers"] --> A
    A -->|"Consented audio upload"| P["OpenAI transcription"]
    P -->|"Reviewable transcript"| A
    B --> C["Content-type router"]
    C --> D["Threat, URL, payment, document and transcript checks"]
    D --> E["Risk scoring and incident guidance"]
    E -->|"Opt-in fixed evidence"| H["OpenAI explanation"]
    E --> G["Result, evidence and limitations"]
    H --> G
    G --> A
    B --> S[("SQLite accounts, summaries, family, moderation and audit")]
    A --> L["Regional guidance and device speech"]
```

The engine uses specialized deterministic check functions. Its score is a weighted rule total. URLs are parsed as text. The service does not connect to submitted destinations and therefore performs no live TLS, ownership, redirect, or reputation check. QR destinations are rendered as text. Transcript checks surface social-engineering cues and do not infer speaker identity or whether the audio was synthesized.

Session tokens are random and hashed at rest. Passwords use scrypt with per-account salts. Session cookies use HttpOnly and SameSite Strict, plus Secure in production. Account permissions are enforced by the API. Browser writes require the client header, and the API applies per-IP and provider-specific rate limits. Uploaded content never controls the explanation prompt, opens destinations, or triggers tools. SQLite retains result summaries for signed-in users and keeps raw source text and files out of scan history. Community moderation masks common identifiers before review, then publishes approved category totals. Administrators should reject submissions containing personal details or unverified patterns.

Family invitations require an explicit acceptance from a guardian account. A second explicit action shares a scan summary in the guardian’s in-app inbox. In a live demo with two people, use separate browser profiles for their sessions. Emergency SOS links to India's official reporting portal and generates local incident notes. [National Cyber Crime Reporting Portal](https://www.cybercrime.gov.in/)

## Deployment

Build the supplied Dockerfile and run the container behind an HTTPS reverse proxy. Mount a persistent writable volume at `/data` owned by the container's `node` user. Configure secrets through the hosting platform. Serve frontend and API on the same origin so cookies and browser write protections work as intended.

```sh
docker build -t kavach-ai .
docker volume create kavach-data
docker run --rm --env-file .env.production --mount source=kavach-data,target=/data -p 127.0.0.1:8787:8787 kavach-ai
```

Use `.env.production` with `HOST=0.0.0.0`, `PORT=8787`, `DB_PATH=/data/kavach.sqlite`, `NODE_ENV=production` and, if applicable, `TRUST_PROXY=1`. Keep the public proxy’s forwarded headers under its control. Serve the proxy over HTTPS. Use one instance with this SQLite and in-memory rate limiter design. Multi-instance hosting requires shared throttling, a shared database, retention policies, and a separate production security review.

## Digital Trust API

`POST /api/v1/analyze` accepts a JSON object authenticated with `Authorization: Bearer <TRUST_API_KEY>`. Limit is 30 business requests per minute across the configured key, subject to an additional IP cap. Authentication failures return 401. Invalid data returns 400, oversized bodies return 413, and throttled requests return 429.

| Field | Type | Details |
| --- | --- | --- |
| text | string | Up to 12,000 characters. Required unless supplying a fictional sample. |
| type | string | auto, message, website, qr, payment, document, or voice. QR uses decoded text. Voice uses a transcript. |
| sample | string | Optional. kyc, job, site, qr, or voice. Uses fictional data. |
| useAi | boolean | Optional. Requests an AI explanation from rule findings if an API key is configured. |

```sh
curl -X POST http://127.0.0.1:8787/api/v1/analyze -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" -d '{"type":"message","sample":"kyc"}'
```

The JSON response contains id, created, type, demo, score, risk, category, indicators, explanation, explanationSource, actions, confidence, limitations, agents, and elapsedMs. Unsupported QR formats use a null score and Unassessed risk. QR responses include the decoded payload so clients can display it without navigation. Business submissions produce an audit event and are excluded from active user scan history.

## Evaluation

Run `npm test` for labeled rule fixtures and a real HTTP integration test using an isolated in-memory database. The ten fixtures include five fictional suspicious inputs and five legitimate inputs. At the Caution threshold, the current rules flag all five fictional suspicious cases and flag one legitimate KYC reminder. The suite prints mean engine latency from the current run and verifies that responses include evidence, next steps, and limitations. This small fixture set measures demo behavior only. It does not estimate real-world detection accuracy or provider latency.

## Three-minute jury walkthrough

- **0:00–0:25** Open the overview and introduce the problem. A message that looks routine can ask someone to act before they have time to verify. KAVACH turns that moment into a clear decision.
- **0:25–1:05** Open Scam Scanner, choose the fictional bank KYC example, and run it. Point out the time pressure, threatened account block, request for KYC, and suspicious domain. Read the recommended independent verification step.
- **1:05–1:35** Open QR Intelligence. Load the fictional refund example or upload the bundled QR PNG from `public/`. Show the decoded UPI destination, preset amount, and refund wording without opening the payment request.
- **1:35–1:55** Analyze the fictional phishing URL. Explain that the score describes visible URL patterns and that the scanner never visits a submitted site.
- **1:55–2:20** Open Regional Assistant, switch to Kannada, and ask about a payment. Play the answer if a compatible device voice is installed.
- **2:20–2:45** With a guardian connection set up in advance, return to the scan and approve sharing its summary. Switch to the guardian account to show the alert in the Family Shield inbox.
- **2:45–3:00** Open Emergency SOS and show the bank-contact guidance, official reporting link, and local incident draft. Close with the tagline.

## Demo scope

The local demo uses React and Express with SQLite. The assistant provides authored multilingual guidance. Live website reputation, ElevenLabs, dedicated speaker or synthetic-audio verification, and outbound SMS or email alerts are outside the implemented integration set. OpenAI paths require credentials. Device voice availability varies by environment.



### Netlify judge demo

Import this repository into Netlify and choose the main branch for production. The checked-in Netlify configuration builds the browser-only demo on pushes to main. Scanners, sample data, regional guidance and incident notes work without a backend or API keys. Accounts, persistent family and moderation workflows, and provider-backed AI are available in the separate local application. Scan inputs and results stay in the browser tab.

To reproduce the judge build locally in PowerShell, run:
    
    $env:VITE_PUBLIC_DEMO = '1'
    npm run build
    Remove-Item Env:VITE_PUBLIC_DEMO
