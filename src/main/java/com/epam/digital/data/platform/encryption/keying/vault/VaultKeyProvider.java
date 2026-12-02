package com.epam.digital.data.platform.encryption.keying.vault;

import com.epam.digital.data.platform.encryption.exception.VaultException;
import com.epam.digital.data.platform.encryption.keying.DataKey;
import com.epam.digital.data.platform.encryption.keying.KeyProvider;
import java.util.Base64;
import java.util.concurrent.locks.ReentrantLock;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@RequiredArgsConstructor
public class VaultKeyProvider implements KeyProvider {

  private final VaultTransitClient vaultClient;
  private final DekCache dekCache;
  private final ReentrantLock fetchLock = new ReentrantLock();

  @Override
  public DataKey getDataKey() {
    DataKey cached = dekCache.get();
    if (cached != null) {
      log.debug("Using cached DEK");
      return cached;
    }

    fetchLock.lock();
    try {
      cached = dekCache.get();
      if (cached != null) {
        log.debug("Using cached DEK (recheck after lock)");
        return cached;
      }

      log.info("DEK cache miss, fetching from Vault");
      var response = vaultClient.generateDataKey();

      if (!response.has("plaintext") || !response.has("ciphertext") || !response.has("key_version")) {
        throw new VaultException("Invalid Vault datakey response structure");
      }

      byte[] plaintextDek = Base64.getDecoder().decode(response.get("plaintext").asText());
      String wrappedDek = response.get("ciphertext").asText();
      int version = response.get("key_version").asInt();

      DataKey dataKey = new DataKey(plaintextDek, wrappedDek, version);
      dekCache.put(dataKey);
      return dataKey;
    } finally {
      fetchLock.unlock();
    }
  }

  @Override
  public byte[] decryptDataKey(String wrappedDek) {
    DataKey cached = dekCache.get();
    if (cached != null && cached.wrappedDek().equals(wrappedDek)) {
      log.debug("Using cached DEK for decryption");
      return cached.plaintextDek();
    }

    log.info("Decrypting wrapped DEK via Vault");
    var response = vaultClient.decryptDataKey(wrappedDek);

    if (!response.has("plaintext")) {
      throw new VaultException("Invalid Vault decrypt response");
    }

    return Base64.getDecoder().decode(response.get("plaintext").asText());
  }
}
