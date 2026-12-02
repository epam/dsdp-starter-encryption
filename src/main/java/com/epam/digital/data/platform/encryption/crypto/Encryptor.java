package com.epam.digital.data.platform.encryption.crypto;

public interface Encryptor {

  EncryptedPayload encrypt(byte[] plaintext);

  byte[] decrypt(EncryptedPayload payload);
}
