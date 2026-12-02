# AGENTS.md — ddm-starter-encryption

> Global code style, Javadoc rules, environment config policy, and Git conventions
> are defined in the Global CLAUDE.md. This file covers only what
> is specific to this library.

## Build & Test Commands

```shell
# Full Maven build with unit tests
mvn verify

# Build without tests
mvn package -DskipTests

# Unit tests only
mvn test

# Run a single test class
mvn test -Dtest=AesGcmEncryptionTest

# Run a single test method
mvn test -Dtest=AesGcmEncryptionTest#decrypt_recoversOriginalPayload
```

> There are **no integration tests** in this project (`src/it/java/` does not exist).
> The `mvn failsafe:integration-test` command from the template is not applicable here.

## Architecture

Single-module Maven library (Spring Boot 4.1.x starter, Java 21). Consumers add it as
a Maven dependency; auto-configuration activates via `META-INF/spring/
org.springframework.boot.autoconfigure.AutoConfiguration.imports` (Spring Boot 3+ style),
gated behind `ddm.encryption.enabled=true`.

### Package structure

```
com.epam.digital.data.platform.encryption
├── autoconfigure/
│   └── EncryptionAutoConfiguration  # @AutoConfiguration entry point, wires Encryptor + KeyProvider
├── config/
│   └── EncryptionProperties         # @ConfigurationProperties("ddm.encryption")
├── crypto/
│   ├── Encryptor                    # encrypt/decrypt contract
│   ├── DefaultEncryptor             # Encryptor impl, delegates to AesGcmEncryption + KeyProvider
│   ├── AesGcmEncryption             # AES/GCM/NoPadding primitive (JDK javax.crypto, no BouncyCastle)
│   ├── EncryptedData                # ciphertext + iv (raw AES-GCM output)
│   └── EncryptedPayload             # ciphertext + iv + wrappedDek + dekVersion (persisted shape)
├── exception/
│   ├── CryptoException
│   └── VaultException
└── keying/
    ├── DataKey                      # plaintext + wrapped DEK, defensively copied
    ├── KeyProvider                  # DEK generation/unwrap abstraction
    └── vault/
        ├── DekCache                 # thread-safe, TTL-based in-memory DEK cache
        ├── VaultTransitClient       # HTTP calls to OpenBao/Vault Transit API
        └── VaultKeyProvider         # KeyProvider impl backed by VaultTransitClient + DekCache
```

### Key patterns

- **Envelope encryption**: a per-tenant/service Data Encryption Key (DEK) is generated and wrapped
  by Vault Transit; the wrapped DEK is stored alongside the ciphertext, never the plaintext DEK.
- **Conditional wiring**: the whole starter is gated by `ddm.encryption.enabled=true`; the Vault
  `KeyProvider` sub-configuration is additionally gated by `@ConditionalOnClass(VaultOperations.class)`
  and `ddm.encryption.key-provider=vault` (default).
- **Pluggable `KeyProvider`**: consumers can supply their own `@Bean KeyProvider` with
  `@ConditionalOnMissingBean(KeyProvider.class)` to replace Vault with another KMS.
- **Double-checked locking**: `VaultKeyProvider` re-checks the cache under `fetchLock` after a
  cache miss to avoid duplicate Vault round-trips under concurrent callers.
- **Defensive copying**: `DataKey` clones the plaintext DEK byte array on construction and on every
  accessor call so callers cannot mutate cached key material.

## Configuration Properties

Consumers configure this starter via `application.yaml`:

```yaml
ddm:
  encryption:
    enabled: true               # false = no starter beans created, no Vault connection attempted
    searchable: true            # consumer-defined: whether to populate a lookup index column
    key-provider: vault         # only supported built-in value; implement KeyProvider for others
    vault:
      path: ${VAULT_TRANSIT_PATH}           # e.g. /v1/transit
      transit:
        key-name: ${VAULT_TRANSIT_KEY_NAME} # transit key name in OpenBao/Vault
    dek:
      cache-ttl-minutes: 10     # how long to keep the DEK in memory before re-fetching from Vault
```

> **Never** add default values for environment-specific properties in production code.
> Use `${ENV_VAR}` without `:default` fallback for `vault.path` and `vault.transit.key-name`.

## Code Style

### Language & toolchain
- Java 21, Spring Boot 4.1.x, Spring Cloud 2025.1.x
- Lombok uses Maven's `provided` scope and is available during compilation.
- Use `var` for local variables where the type is obvious from context

### Dependency injection
- **Constructor injection only** — never `@Autowired` field injection
- Annotate beans with `@Component`; use `@Configuration` + `@Bean` for infrastructure
- Prefer `@ConditionalOn*` annotations over runtime `if` checks for optional beans

### Logging
- Use Lombok `@Slf4j` (`log.debug/info/error`) — see `DekCache`, `VaultKeyProvider`, `VaultTransitClient`

### Imports & naming
- **Never** use fully qualified class names inline — always add an import
- Classes: `PascalCase`
- Methods and variables: `camelCase`
- Constants: `UPPER_SNAKE_CASE`
- Packages: `lowercase`
- Jackson types come from `tools.jackson.databind.*` (Jackson 3 / Spring Boot 4), not
  `com.fasterxml.jackson.*`

### Formatting
- Max line length: 120 characters
- Indentation: 2 spaces (no tabs)
- Follow Google Java Style Guide

### Javadoc
- Add Javadoc (`/** */`) to all public classes and public/package-private methods
- Include `@param`, `@return`, `@throws` tags where applicable
- Use `{@link}`, `{@code}` for references and inline code
- Use `//` only for short clarifying comments inside method bodies — never to describe
  what a class or method does

### Copyright header
Every new file must carry the Apache 2.0 license header:
```java
/*
 * Copyright 2026 EPAM Systems.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
```

## Testing Conventions

- **Location**: `src/test/java/` — mirrors main source package structure
- **Naming**: `*Test.java`
- **Framework**: JUnit 5 + Mockito; no Spring context in any test
- **Class annotation**: `@ExtendWith(MockitoExtension.class)` on tests that use mocks
- **Mocks**: `@Mock` for collaborators; constructor-wire the class under test manually
- **Assertions**: AssertJ (`assertThat(...)`) throughout
- **Method naming**: `methodUnderTest_expectedBehavior` style (e.g.
  `decrypt_tamperedCiphertext_throwsCryptoException`)
- **Lifecycle**: `@BeforeEach` for shared setup; no `@AfterEach` teardown needed
- No `@SpringBootTest`, no TestContainers, no WireMock — `VaultOperations` is mocked directly

### Coverage exclusions (Sonar)
The following are excluded from coverage enforcement and do not need tests:
- All `*config*` classes (e.g. `EncryptionProperties`)
- `EncryptionAutoConfiguration` (wiring only, exercised by consumer integration tests)

## Git Conventions

- Commit message format: `[TICKET-ID] Short description` (imperative, under 72 chars)
- Run `mvn verify` before committing
- Never create git worktrees
