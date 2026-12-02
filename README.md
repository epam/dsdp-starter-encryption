# ddm-starter-encryption

Spring Boot auto-configuration starter providing envelope-encryption primitives: a byte-array
`Encryptor` (AES/GCM) backed by a pluggable `KeyProvider` that generates and unwraps per-record
Data Encryption Keys (DEKs) via OpenBao/Vault Transit.

The starter does **not** provide any JPA entity, repository, or store abstraction — it only
hands you an `Encryptor` bean. Persisting the resulting ciphertext (in whatever table/column shape
your service needs) is up to the consuming service.

---

## How it works

```
YourService ──▶ Encryptor.encrypt(plaintext) ──▶ EncryptedPayload(ciphertext, iv, wrappedDek, dekVersion)
                        │                                  │
                        ▼                                  ▼
                 AesGcmEncryption                    KeyProvider (Vault Transit)
                 (AES/GCM/NoPadding)                  ├─ DekCache (TTL, in-memory)
                                                       └─ VaultTransitClient (HTTP → Vault Transit)
```

- `KeyProvider.getDataKey()` returns a `DataKey` (plaintext DEK + its wrapped form + version),
  generating a fresh one via Vault Transit on cache miss and caching it for `dek.cache-ttl-minutes`.
- `Encryptor.encrypt(byte[])` asks the `KeyProvider` for the current DEK, encrypts with
  `AesGcmEncryption`, and returns an `EncryptedPayload` carrying everything needed to decrypt later
  (ciphertext, IV, the *wrapped* DEK, and its Vault key version) — the plaintext DEK itself is never
  part of the payload.
- `Encryptor.decrypt(EncryptedPayload)` asks the `KeyProvider` to unwrap the stored `wrappedDek`
  (reusing the cached plaintext DEK if it still matches) and decrypts with `AesGcmEncryption`.

Your service is responsible for mapping `EncryptedPayload` fields onto whatever storage you use
(JPA columns, a document store, etc.) and for deciding when to call `encrypt`/`decrypt`.

---

## Usage

### 1. Add Maven dependency

```xml
<dependency>
  <groupId>com.epam.digital.data.platform</groupId>
  <artifactId>ddm-starter-encryption</artifactId>
</dependency>
```

### 2. Configure `application.yml`

```yaml
ddm:
  encryption:
    enabled: true               # false = no starter beans created, no Vault connection attempted
    key-provider: vault         # only built-in value; set anything else to disable Vault wiring
    vault:
      path: ${VAULT_TRANSIT_PATH}           # e.g. transit
      transit:
        key-name: ${VAULT_TRANSIT_KEY_NAME} # transit key name in OpenBao/Vault
    dek:
      cache-ttl-minutes: 10     # how long to keep the DEK in memory before re-fetching from Vault
```

When `enabled: false`, none of the starter beans are created and no Vault connection is attempted.

> `searchable` and `table-name` properties exist on `EncryptionProperties` as free-form flags for
> consumers to read via injected `EncryptionProperties` — the starter itself does not act on them.

### 3. Inject `Encryptor` and encrypt/decrypt byte payloads

```java
@Component
@RequiredArgsConstructor
public class YourEntityStore {

  private final Encryptor encryptor;
  private final ObjectMapper objectMapper;
  private final YourEncryptedRepository repository;

  public void save(YourEntity entity) {
    byte[] plaintext = objectMapper.writeValueAsBytes(entity);
    EncryptedPayload payload = encryptor.encrypt(plaintext);

    var record = new YourEncryptedRecord();
    record.setId(entity.getId());
    record.setCiphertext(payload.ciphertext());
    record.setIv(payload.iv());
    record.setWrappedDek(payload.wrappedDek());
    record.setDekVersion(payload.dekVersion());
    repository.save(record);
  }

  public YourEntity findById(UUID id) {
    var record = repository.findById(id).orElseThrow();
    var payload = new EncryptedPayload(
        record.getCiphertext(), record.getIv(), record.getWrappedDek(), record.getDekVersion());
    byte[] plaintext = encryptor.decrypt(payload);
    return objectMapper.readValue(plaintext, YourEntity.class);
  }
}
```

The entity/record classes, JPA repository, and table schema above are entirely up to the
consuming service — the starter has no opinion on persistence.

---

## What the starter provides

| Provided | Details |
|----------|---------|
| `EncryptionProperties` | `@ConfigurationProperties("ddm.encryption")` — enabled flag, Vault path/key, DEK cache TTL |
| `Encryptor` / `DefaultEncryptor` | `encrypt(byte[]) → EncryptedPayload`, `decrypt(EncryptedPayload) → byte[]` |
| `AesGcmEncryption` | AES/GCM/NoPadding primitive, 12-byte IV, 128-bit tag (JDK `javax.crypto`, no BouncyCastle) |
| `KeyProvider` | Abstraction over DEK generation/unwrap — implement your own to replace Vault |
| `VaultKeyProvider` | `KeyProvider` impl backed by `VaultTransitClient` + `DekCache` |
| `VaultTransitClient` | HTTP calls to OpenBao/Vault Transit `datakey`/`decrypt` endpoints |
| `DekCache` | Thread-safe, TTL-based in-memory cache for the current DEK |

All beans are created only when `ddm.encryption.enabled=true`. The Vault-backed `KeyProvider` is
additionally gated on `VaultOperations` being on the classpath and `key-provider=vault` (the
default).

---

## Extending with a custom key provider

Implement `KeyProvider` and register it as a Spring bean; it takes priority over the built-in
Vault configuration:

```java
@Bean
@ConditionalOnMissingBean(KeyProvider.class)
public KeyProvider myKeyProvider() {
  return new MyKmsKeyProvider(...);
}
```

Set `ddm.encryption.key-provider` to anything other than `vault` so the built-in
`VaultKeyProviderConfiguration` does not activate.

---

## License
ddm-starter-encryption is Open Source software released under the Apache 2.0 license.
