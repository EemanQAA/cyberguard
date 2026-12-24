# Test plan

## Levels

| Level | Where | What it proves |
|---|---|---|
| Unit | `tests/CyberGuard.UnitTests` | the engines (`PasswordAnalyzer`, `UrlRiskEngine`, `PiiDetector`, `UrlFeatureExtractor`) give the right answers |
| Integration | to be created: `tests/CyberGuard.IntegrationTests` | endpoints, auth and database work together |
| Manual | Swagger or `docs/api-requests.http` | quick check before a demo |

Run unit tests: `dotnet test`.

## Unit test coverage today

| Engine | Test file |
|---|---|
| PasswordAnalyzer | `PasswordAnalyzerTests.cs`, `PasswordAnalyzerExtraTests.cs` |
| UrlRiskEngine | `UrlRiskEngineTests.cs`, `UrlRiskEngineExtraTests.cs` |
| UrlFeatureExtractor | `UrlFeatureExtractorTests.cs` |
| PiiDetector | `PiiDetectorTests.cs` |

## Integration test cases

Use `WebApplicationFactory<Program>` (`Program` is already public for this) with a test
database. Each case lists the expected status.

### Authentication

| # | Case | Expected |
|---|---|---|
| A1 | Register with a valid email and password | 201 |
| A2 | Register with the same email twice | 400 |
| A3 | Register with a weak password (under 8 characters) | 400 |
| A4 | Login with the right password | 200 with `accessToken` |
| A5 | Login with a wrong password | 401 |
| A6 | Any protected endpoint without a token | 401 |
| A7 | Refresh with a valid cookie | 200, new token |
| A8 | Reuse an old refresh token | 401 and the whole token family is revoked |

### Cross-user access (the most important test)

User A creates a record. User B, with their own token, tries to use it.

| # | Case | Expected |
|---|---|---|
| X1 | B reads A's URL scan by id | 404 |
| X2 | B deletes A's URL scan | 404, and A can still read it |
| X3 | B reads A's PII scan by id | 404 |
| X4 | B changes the status of A's alert | 404 |
| X5 | B edits the note of A's saved report | 404 |
| X6 | B lists scans | only B's own items, never A's |

### Per module

| Module | Cases |
|---|---|
| Password checks | create, list (paged), get, delete; missing id gives 404 |
| Wordlist | add, duplicate word gives 409, update, delete |
| URL scans | scan a valid URL gives 201 with score and reasons; an unsafe or invalid URL gives 400; set verdict gives 204 |
| PII scans | scan text with an email gives a masked finding; the raw text is never in the response |
| Reports | bookmark with exactly one scan id works; with none or two gives 400 |
| Alerts | list, filter by status, mark one read, mark all read, delete |
| Dashboard | new user: score 100 and label Excellent; after weak passwords the score drops |
| History | contains items of all three types, newest first |
| Health | `GET /health` is 200 when the database is reachable |

## Privacy checks (manual)

1. Scan text containing a fake card number. Open the `PiiScans` table in Supabase. The raw
   text must not be there, only masked findings.
2. Check the API console log. It must not show the pasted text or any password.
