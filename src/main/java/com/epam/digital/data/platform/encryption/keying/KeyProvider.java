package com.epam.digital.data.platform.encryption.keying;

/**
 * Abstraction over key management backends (e.g. OpenBao/Vault Transit, AWS KMS).
 * Implementations are responsible for DEK generation, caching and unwrapping.
 */
public interface KeyProvider {

  DataKey getDataKey();

  byte[] decryptDataKey(String wrappedDek);
}
