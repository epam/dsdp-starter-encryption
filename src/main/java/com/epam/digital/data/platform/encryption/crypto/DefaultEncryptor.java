package com.epam.digital.data.platform.encryption.crypto;

import com.epam.digital.data.platform.encryption.keying.KeyProvider;
import com.epam.digital.data.platform.encryption.keying.DataKey;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class DefaultEncryptor implements Encryptor {

  private final KeyProvider keyProvider;
  private final AesGcmEncryption aesGcm;

  @Override
  public EncryptedPayload encrypt(byte[] plaintext) {
    DataKey dataKey = keyProvider.getDataKey();
    EncryptedData encrypted = aesGcm.encrypt(plaintext, dataKey.plaintextDek());
    return new EncryptedPayload(encrypted.ciphertext(), encrypted.iv(), dataKey.wrappedDek(), dataKey.version());
  }

  @Override
  public byte[] decrypt(EncryptedPayload payload) {
    byte[] dek = keyProvider.decryptDataKey(payload.wrappedDek());
    return aesGcm.decrypt(payload.ciphertext(), payload.iv(), dek);
  }
}
