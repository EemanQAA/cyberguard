# CyberGuard: personal security toolkit

**Course:** CS-301 L Full Stack Web Development Lab, Air University Islamabad, Fall 2026
**Team:** Eeman Qamar (233097), Zoya Khalid (230923), Maha Amber (233106), Erum (230983)
**Repository:** https://github.com/EemanQAA/cyberguard
**Jira board:** https://eemanqamar13.atlassian.net/jira/software/projects/SCRUM/boards/1

CyberGuard is one place to check a password, test a suspicious link for phishing and scan text for personal data or leaked secrets. Each user's results are saved, combined into a security-hygiene score, and turned into alerts when something is risky.

| Module | What it does | Owner |
|---|---|---|
| Users & auth | Register, log in, refresh and log out with JWT plus rotating refresh tokens; profile; change password; delete account | Eeman |
| Password checker | Strength meter that runs **on the device**, so the password is never sent; save, view and delete results | Zoya |
| Wordlist | Full CRUD for personal words; the checker also catches look-alikes (@ for a, 0 for o, 3 for e) | Zoya |
| Scan history | One filterable UNION query across all tools, with CSV export | Zoya |
| ML model | LightGBM trained on PhiUSIIL + a second public URL dataset (613k URLs), tuned with Optuna, calibrated, exported to ONNX | Zoya |
| URL scanner | 16 heuristic rules plus the ONNX model (hybrid score), DNS and IP geolocation, OpenStreetMap map, Safe/Phishing verdict | Maha |
| PII scanner | 14 detectors (CNIC, Luhn-checked cards, API keys, JWTs, private keys and more), masked findings with line numbers | Erum |
| Saved reports | Bookmark any result with a title and note; filter, search and edit | Erum |
| Dashboard | Weighted hygiene score, statistics, open alerts, recent activity | Erum |
| Alerts | Created automatically by risky results; New → Read → Reviewed; mark all as read; delete | Eeman |
| AI assistant | Groq or Gemini explains any result in plain language and answers security questions | Shared |

## Architecture

```text
Browser (Blazor WebAssembly)  ─┐
                               ├─ CyberGuard.UI (Razor Class Library: every page and component)
Windows / Android (.NET MAUI) ─┘            │  HTTPS + JWT
                                            ▼
CyberGuard.Api        controllers, rate limits, ProblemDetails, Serilog, serves the web client
CyberGuard.Infrastructure  EF Core + Npgsql, Identity, JWT, ONNX Runtime, ipwho.is + Polly, Gemini
CyberGuard.Application     use-case services, DTOs, validation, ports (interfaces)
CyberGuard.Domain          entities, URL rules, PII detectors, URL feature extractor (no dependencies)
CyberGuard.Shared          PasswordAnalyzer (runs inside the client)
                                            ▼
                         PostgreSQL (Supabase, or local via Docker)
```

Dependencies only point inwards, and architecture tests in `tests/CyberGuard.UnitTests` enforce that.

## 1. Run it (Visual Studio 2022 or the dotnet CLI)

Requirements: .NET 8 SDK, and a PostgreSQL connection (the team's Supabase database, or Docker). The MAUI app also needs the **.NET Multi-platform App UI** workload in Visual Studio.

```bash
git clone https://github.com/EemanQAA/cyberguard.git
cd cyberguard
cp src/CyberGuard.Api/appsettings.Development.json.example src/CyberGuard.Api/appsettings.Development.json
# edit it: Supabase connection string, a 32+ character Jwt:SigningKey, and (optional) Gemini:ApiKey
dotnet run --project src/CyberGuard.Api --launch-profile https
```

Open **https://localhost:7291**. The API serves the web client, so this one command runs the whole application. Swagger is at `/swagger`.

Notes:

- In Development the API applies pending migrations on start-up. The new migration `FinalSubmissionFeatures` adds the new columns and fixes up existing rows on the shared database.
- If you see a certificate warning, run `dotnet dev-certs https --trust` once.
- On Windows PowerShell, use `Copy-Item` instead of `cp`.

### Desktop / Android app (.NET MAUI Blazor Hybrid)

1. Start the API as above.
2. In Visual Studio, set **CyberGuard.Maui** as the startup project, choose **Windows Machine**, and press F5.
3. For Android, choose an emulator. The app reaches the API at `http://10.0.2.2:5042`, so start the API with `--launch-profile http`.

The MAUI app uses the same pages as the website. It keeps the refresh token in the device's secure storage and sends `X-Client: native`, so the API returns the token in the response body instead of a cookie.

### Docker (API, web and a local Postgres)

```bash
docker compose up --build          # then open http://localhost:8080
```

## 2. AI assistant (Groq or Gemini, both free)

**Groq (recommended, higher free limits):**

1. Create a key at https://console.groq.com/keys. It starts with `gsk_`.
2. Add it to `appsettings.Development.json`: `"Groq": { "ApiKey": "gsk_..." }`.

**Gemini:** create a key at https://aistudio.google.com/app/apikey and add it as `"Gemini": { "ApiKey": "..." }`.

When `Groq:ApiKey` is set, the app uses Groq; otherwise it uses Gemini. To force one, set `"Ai": { "Provider": "Groq" }` or `"Gemini"`. The model names are in `Groq:Model` (default `openai/gpt-oss-20b`) and `Gemini:Model` (default `gemini-2.5-flash`), so you can change them if a provider retires a model. Restart the API after editing the file.

The key stays on the server. Prompts are built only from stored summaries (scores, reasons and masked findings), never from a password or pasted text. Without any key, the AI buttons are hidden and everything else works.

## 3. Machine-learning model

The trained model ships in `src/CyberGuard.Infrastructure/MachineLearning/models/`: `phishing_v1.onnx` and `metadata.json`. To retrain it:

```bash
cd ml
pip install -r requirements.txt
# ml/data/PhiUSIIL_Phishing_URL_Dataset.csv  from https://archive.ics.uci.edu/dataset/967
# ml/data/malicious_urls_dataNN.csv           = data/dataNN.csv from https://github.com/bhattsameer/Malicious-URL-Detection-using-Machine-Learning
python train.py --trials 30 --folds 3 --tune-rows 60000
```

There is also a manual GitHub Actions workflow, **Train phishing model**. Read **[docs/ML_EVALUATION.md](docs/ML_EVALUATION.md)** before the viva. It explains why we rejected the first "99.5% F1" model (a dataset shortcut), how a second dataset fixed it, and the test results of the shipped model: F1 0.74, ROC-AUC 0.93, 13 of 14 real links correct.

## 4. Tests

```bash
dotnet test tests/CyberGuard.UnitTests          # 85 tests, including the 1,000-URL Python/C# feature-parity gate
CYBERGUARD_TEST_DB="Host=localhost;Database=cyberguard_test;Username=...;Password=..." \
  dotnet test tests/CyberGuard.IntegrationTests  # 7 API tests against real PostgreSQL (skipped if the variable is not set)
python tests/smoke/api_smoke_test.py http://localhost:5042   # 96 end-to-end checks across every endpoint
```

CI (`.github/workflows/ci.yml`) builds `CyberGuard.Ci.slnf`, which is everything except the MAUI host. It runs both test projects against a Postgres service container and builds the Docker image. On `main`, it also applies migrations to Supabase.

## 5. Security and privacy (non-functional requirements)

- **Passwords never leave the device.** `PasswordAnalyzer` runs in WebAssembly or MAUI, and the save request has no field that could carry a password. A test enforces this.
- **Pasted text is not stored.** It is scanned in memory and only masked findings are saved (for example `4111 **** **** 1111`). Request bodies are never logged.
- **Per-user data.** Every query filters by the user id from the JWT, so another user's id returns 404 (IDOR test).
- **Login protection.** Five failed logins lock the account for 15 minutes. Rate limits: login and register 6 per minute per IP, scans 30 per minute per user, AI 10 per minute per user.
- **Tokens.** Refresh tokens are stored as SHA-256 hashes and rotate on every use. Reuse of an old token revokes the whole token family. Access tokens are kept only in memory, and the refresh token is in an HttpOnly, SameSite=Strict cookie.
- **Resilience.** Geolocation uses Polly: retry with jitter, a circuit breaker and a 3 s timeout. If the lookup fails, the scan still succeeds and shows "location unavailable". If the model file is missing, scans fall back to rules only.
- **Operations.** Structured Serilog logs with a correlation id; `/health` reports the database and the model; responses use `Cache-Control: private, no-store`.

## 6. REST API (all under `/api/v1`)

| Area | Endpoints |
|---|---|
| Auth | `POST auth/register`, `POST auth/login`, `POST auth/refresh`, `POST auth/logout` |
| Users | `GET/PUT/DELETE users/me`, `POST users/me/password` |
| Password checks | `GET/POST password-checks`, `GET/DELETE password-checks/{id}` |
| Wordlist | `GET/POST wordlist`, `PUT/DELETE wordlist/{id}`, `GET wordlist/words` (ETag), `GET wordlist/categories` |
| URL scans | `GET/POST url-scans`, `GET/DELETE url-scans/{id}`, `PATCH url-scans/{id}/verdict`, `GET model/info` |
| PII scans | `GET/POST pii-scans`, `GET/DELETE pii-scans/{id}` |
| Reports | `GET/POST reports`, `GET/PATCH/DELETE reports/{id}` |
| Alerts | `GET alerts`, `GET alerts/summary`, `PATCH alerts/{id}/status`, `POST alerts/mark-all-read`, `DELETE alerts/{id}` |
| History | `GET history?type=&from=&to=&risk=&page=`, `GET history/export` (CSV) |
| Dashboard | `GET dashboard` |
| AI | `GET ai/status`, `POST ai/explain`, `POST ai/ask` |
| Health | `GET /health` (public) |

See **[docs/TRACEABILITY.md](docs/TRACEABILITY.md)** for where each user story (US-01 to US-26) is implemented.

## 7. Contributing (lab rule: every member pushes daily)

```bash
git checkout -b feature/<your-name>-<module>
git add <your files>
git commit -m "SCRUM-<n>: what you did"
git push -u origin feature/<your-name>-<module>
```

Open a pull request into `main`; CI must be green. Merging into `main` runs the migration job against the **live shared Supabase database**, so test migrations locally first.

CI needs these GitHub Actions secrets, set under **Settings → Secrets and variables → Actions**:

| Secret | Value |
|---|---|
| `SUPABASE_DB_CONNECTION` | The direct connection string from `appsettings.Development.json` |
| `JWT_SIGNING_KEY` | The same signing key |

> **Never commit** `appsettings.Development.json`, a connection string, the JWT key or the Gemini key.

## 8. Known limitations

- The ML model (F1 0.74) does not reach every original Table 20 target; those targets relied on a dataset shortcut. See `docs/ML_EVALUATION.md`.
- JWTs are signed with HS256 behind `IJwtTokenService`. The design doc's ES256 key rotation would only change that one class.
- IP geolocation uses the free ipwho.is service and OpenStreetMap tiles, so both need internet access. Without them, scans still work but show "location unavailable".
