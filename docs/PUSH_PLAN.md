# Who pushes what (lab rule: every member pushes their own module)

Run these from the repository root after extracting the final code. Each member does it from their own
machine and GitHub account, on their own branch, and then opens a pull request into `main`.

## Eeman: users, auth, alerts, app shell, DevOps
```bash
git checkout -b feature/eeman-final
git add src/CyberGuard.Infrastructure/Identity src/CyberGuard.Application/Features/Auth src/CyberGuard.Application/Abstractions/IAuthService.cs \
        src/CyberGuard.Api/Controllers/AuthController.cs src/CyberGuard.Api/Controllers/UsersController.cs \
        src/CyberGuard.Application/Features/Alerts src/CyberGuard.Api/Controllers/AlertsController.cs \
        src/CyberGuard.Api/Program.cs src/CyberGuard.Api/Middleware src/CyberGuard.Api/Services src/CyberGuard.Api/*.json src/CyberGuard.Api/*.example \
        src/CyberGuard.Api/Properties src/CyberGuard.Api/CyberGuard.Api.csproj src/CyberGuard.Api/CyberGuard.Api.http src/CyberGuard.Api/Dockerfile \
        src/CyberGuard.Infrastructure/Background src/CyberGuard.Infrastructure/DependencyInjection.cs src/CyberGuard.Infrastructure/CyberGuard.Infrastructure.csproj \
        src/CyberGuard.Infrastructure/Persistence src/CyberGuard.Infrastructure/Migrations src/CyberGuard.Domain/Entities src/CyberGuard.Domain/Enums src/CyberGuard.Application/Common \
        src/CyberGuard.Application/CyberGuard.Application.csproj \
        src/CyberGuard.UI/Layout src/CyberGuard.UI/Services src/CyberGuard.UI/Models src/CyberGuard.UI/Pages/Login.razor src/CyberGuard.UI/Pages/Profile.razor \
        src/CyberGuard.UI/Pages/Alerts.razor src/CyberGuard.UI/CyberGuardApp.razor src/CyberGuard.UI/_Imports.razor src/CyberGuard.UI/CyberGuard.UI.csproj \
        src/CyberGuard.UI/wwwroot src/CyberGuard.UI/Components src/CyberGuard.Web src/CyberGuard.Maui \
        CyberGuard.sln CyberGuard.Ci.slnf docker-compose.yml .github .gitignore README.md docs/PUSH_PLAN.md
git commit -m "SCRUM-5/9/11: auth hardening, alerts lifecycle, Blazor + MAUI shell, CI and Docker"
git push -u origin feature/eeman-final
```

## Zoya: password checker, wordlist, history, ML training
```bash
git checkout -b feature/zoya-final
git add src/CyberGuard.Shared src/CyberGuard.Application/Features/PasswordChecks src/CyberGuard.Application/Features/Wordlist \
        src/CyberGuard.Application/Features/History src/CyberGuard.Api/Controllers/PasswordChecksController.cs \
        src/CyberGuard.Api/Controllers/WordlistController.cs src/CyberGuard.Api/Controllers/HistoryController.cs \
        src/CyberGuard.UI/Pages/PasswordChecker.razor src/CyberGuard.UI/Pages/Wordlist.razor src/CyberGuard.UI/Pages/History.razor \
        ml docs/ML_EVALUATION.md .github/workflows/train-model.yml \
        tests/CyberGuard.UnitTests/PasswordAnalyzerTests.cs tests/CyberGuard.UnitTests/FeatureParityTests.cs tests/CyberGuard.UnitTests/TestData
git commit -m "SCRUM-6/10: on-device password engine, wordlist CRUD, unified history + CSV, LightGBM/ONNX pipeline"
git push -u origin feature/zoya-final
```

## Maha: URL scanner, ML integration, geolocation and map
```bash
git checkout -b feature/maha-final
git add src/CyberGuard.Application/Features/UrlScans src/CyberGuard.Application/Abstractions/IPhishingModel.cs \
        src/CyberGuard.Application/Abstractions/IGeoLocationService.cs src/CyberGuard.Infrastructure/MachineLearning \
        src/CyberGuard.Domain/Engines/UrlRiskEngine.cs src/CyberGuard.Domain/Engines/UrlFeatureExtractor.cs \
        src/CyberGuard.Infrastructure/GeoLocation src/CyberGuard.Infrastructure/Network src/CyberGuard.Api/Controllers/UrlScansController.cs \
        src/CyberGuard.UI/Pages/UrlScanPage.razor tests/CyberGuard.UnitTests/UrlFeatureExtractorTests.cs \
        tests/CyberGuard.UnitTests/UrlRiskEngineNewRulesTests.cs tests/CyberGuard.UnitTests/CalibrationTableTests.cs
git commit -m "SCRUM-7: hybrid ML + rules scoring with ONNX Runtime, cached DNS/geolocation with Polly, Leaflet map"
git push -u origin feature/maha-final
```

## Erum: PII scanner, saved reports, dashboard, testing and docs
```bash
git checkout -b feature/erum-final
git add src/CyberGuard.Domain/Engines/PiiDetector.cs src/CyberGuard.Application/Features/PiiScans src/CyberGuard.Application/Features/Reports src/CyberGuard.Application/Features/Dashboard \
        src/CyberGuard.Application/Features/Ai src/CyberGuard.Application/Abstractions/IAiAssistant.cs src/CyberGuard.Infrastructure/Ai \
        src/CyberGuard.Api/Controllers/PiiScansController.cs src/CyberGuard.Api/Controllers/ReportsController.cs \
        src/CyberGuard.Api/Controllers/DashboardController.cs src/CyberGuard.Api/Controllers/AiController.cs src/CyberGuard.Api/Controllers/HealthController.cs \
        src/CyberGuard.UI/Pages/PiiScanner.razor src/CyberGuard.UI/Pages/Reports.razor src/CyberGuard.UI/Pages/DashboardPage.razor \
        src/CyberGuard.UI/Pages/Assistant.razor tests docs/TRACEABILITY.md
git commit -m "SCRUM-8/12: PII detectors with masking, saved reports, hygiene dashboard, Gemini assistant, integration + smoke tests"
git push -u origin feature/erum-final
```

Merge order: Eeman, then Zoya, then Maha, then Erum. The projects depend on each other, so `main` only builds once all four are merged.
