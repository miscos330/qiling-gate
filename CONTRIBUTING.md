# Contributing to QilingGate

Thanks for considering a contribution to QilingGate!

## Local Development Prerequisites

- **.NET 8 SDK** (or newer with `DOTNET_ROLL_FORWARD=Major`)
- Optional for SDK checks:
  - **Node.js 22+** (TypeScript SDK, Web console syntax, Edge helpers, live E2E script)
  - **Python 3.10+** (Python SDK)
  - **CMake + C++20 compiler** (GCC/Clang/MSVC for `sdks/cpp`)
  - **PostgreSQL 17** (optional local integration tests via `QILING_TEST_POSTGRES_DSN`)

## Running Verification Locally

```bash
# 1. Core .NET unit tests (SQLite)
dotnet test QilingGate.sln -c Release

# 2. Optional PostgreSQL 17 integration test
export QILING_TEST_POSTGRES_DSN="Host=127.0.0.1;Port=5432;Database=qiling_test;Username=postgres;Password=postgres"
dotnet test server/QilingGate.Tests/QilingGate.Tests.csproj -c Release --filter "FullyQualifiedName~PostgresIntegrationTests"

# 3. Web console check
node --check server/QilingGate.Server/wwwroot/app.js

# 4. C++20 SDK tests
cmake -S sdks/cpp -B build-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build-cpp
ctest --test-dir build-cpp --output-on-failure
```

## Pull Request Guidelines

1. Keep pull requests focused and minimal; avoid bundling unrelated refactors.
2. Never add real secrets, tokens, private keys, or proprietary business logic.
3. Preserve core security invariants:
   - Never persist CSRF or session tokens in `localStorage`.
   - Never hold database row locks across cryptographic signing calls.
   - Use constant-time comparisons for secrets, HMACs, and CSRF tokens.
   - Add or update xUnit tests for protocol, storage, or RBAC behavior changes.
4. All CI jobs (`.NET 8`, `PostgreSQL 17`, `Live HTTP E2E`, `SDKs & Edge`, `Gitleaks`, `Docker`) must pass.

## License

By contributing, you agree that your contributions will be licensed under the [Apache License, Version 2.0](./LICENSE).
