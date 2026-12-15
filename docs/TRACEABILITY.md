# Requirement traceability

This table maps every user story in the design document to its implementation. Unless a path starts with `ml/` or `tests/`, it is relative to `src/`.

| ID | Story | Implementation | How it is checked |
|---|---|---|---|
| US-01 | Register | `Infrastructure/Identity/AuthService.RegisterAsync` (email check, password of 10+ characters with upper case, lower case and a digit, welcome Info alert); `UI/Pages/Login.razor` | Smoke test, integration tests |
| US-02 | Log in and stay signed in | 15-minute JWT plus 7-day rotating refresh token (HttpOnly cookie on the web, SecureStorage on MAUI); lockout after 5 failures for 15 minutes; login rate limit of 6 per minute per IP (`Api/Program.cs`); `UI/Services/AuthSession.cs` refreshes the token silently | Smoke test (rotation, reuse detection, lockout, 429) |
| US-03 | Log out | `AuthController.Logout` revokes the token family and clears the cookie | Smoke test |
| US-04 | View and update profile | `UsersController` `GET` and `PUT me` (display name 2-50 characters; changing the email needs the current password); `UI/Pages/Profile.razor` | Smoke test |
| US-05 | Delete account | `DELETE users/me` with the password; all owned rows are removed by cascade | Integration test `DeleteAccount_RemovesAllOwnedRows` |
| US-06 | Password strength as you type | `Shared/PasswordAnalysis/PasswordAnalyzer.cs`, run in the client by `UI/Pages/PasswordChecker.razor` | `PasswordAnalyzerTests`; `ArchitectureAndPrivacyTests` (no password field) |
| US-07 | Save a check | `PasswordCheckService.SaveAsync` stores only entropy, score, rating, length bucket and rule flags | Integration test (extra password field is ignored) |
| US-08 | View and delete checks | Paged list (20 per page); delete is per user | Smoke test, IDOR test |
| US-09 | Personal wordlist | `WordlistService` (3-64 characters, unique per user, fixed categories); substitution matching in `PasswordAnalyzer.Normalize` | `PasswordAnalyzerTests.Analyze_WordlistMatch_*` |
| US-10 | Search, edit and delete words | Prefix search; uniqueness checked again on edit; ETag on `wordlist/words` | Smoke test |
| US-11 | Scan a URL | `UrlScanService.ScanAsync`: risk score 0-100, Low/Medium/High level, reasons, ML confidence; the URL is never fetched | Smoke test |
| US-12 | Trained model | `Infrastructure/MachineLearning/OnnxPhishingModel.cs`; fallback to `HeuristicOnlyModel` ("rules only"); the model version is stored with each scan | `FeatureParityTests`, integration test |
| US-13 | Server location on a map | `CachedDnsResolver` + `CachedGeoLocationService` (ipwho.is, Polly); `UI/Components/LeafletMap.razor` (OpenStreetMap) | Manual, plus a resilience fallback |
| US-14 | Safe or Phishing verdict | `PATCH url-scans/{id}/verdict`, saved on `UrlScan.Verdict` and `VerdictAt` | Smoke test |
| US-15 | View and delete URL scans | The report reloads from stored data; deleting a scan also deletes its saved reports | Smoke test |
| US-16 | Retrain and publish | `ml/train.py`, `.github/workflows/train-model.yml`; the model is switched through `MachineLearning:*` configuration | Parity test in CI |
| US-17 | PII and secret scan | `Domain/Engines/PiiDetector.cs` (14 detectors, Luhn check, 100 KB limit) | `PiiDetectorTests` |
| US-18 | Masked findings | Masking functions; line numbers are kept | `PiiDetectorTests`, integration test (raw text is not in the database) |
| US-19 | View and delete PII scans | `PiiScansController` | Smoke test |
| US-20 | Bookmark a result | `SavedReportService.BookmarkAsync` (exactly one source; title 3-100 characters; note up to 1,000 characters; the source must belong to the user) | Smoke test |
| US-21 | Filter and edit reports | Type filter, text search, `PATCH` updates `UpdatedAt` | Smoke test |
| US-22 | Dashboard hygiene score | `DashboardService` (40/30/30 weights, rescaled when a component is missing, "No score yet", 60 s cache) | Smoke test |
| US-23 | Automatic alerts | High URL risk or High PII finding raises a High alert; a Weak password raises a Medium alert; system notices are Info | Smoke test, integration test |
| US-24 | Read, review and delete alerts | `AlertService` (New → Read → Reviewed only; mark all as read) | Smoke test |
| US-25 | Unified history | `HistoryService` (one UNION ALL query; filters for tool, date and risk; paged) | Smoke test |
| US-26 | Export history as CSV | `GET history/export` (summarised fields only; spreadsheet formula injection neutralised) | Smoke test |
| NFR-01 to NFR-13 | Privacy, security, performance, resilience, maintainability, observability | See README section 5 | Unit, integration and smoke tests |
| Extra | AI explanations (Gemini) | `Application/Features/Ai/AiExplainService.cs`, `Infrastructure/Ai/GeminiAssistant.cs`, `UI/Pages/Assistant.razor`, `UI/Components/AiExplain.razor` | `GeminiAssistantTests`; returns 503 when no key is configured |
