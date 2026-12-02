package com.epam.digital.data.platform.encryption.crypto;

import com.epam.digital.data.platform.encryption.exception.CryptoException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AesGcmEncryption {

  private static final String ALGORITHM = "AES/GCM/NoPadding";
  private static final int GCM_TAG_LENGTH = 128;
  private static final int IV_LENGTH = 12;
  private static final String AES = "AES";
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  public EncryptedData encrypt(byte[] plaintext, byte[] dek) {
    try {
      byte[] iv = generateIv();
      Cipher cipher = Cipher.getInstance(ALGORITHM);
      cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dek, AES), new GCMParameterSpec(GCM_TAG_LENGTH, iv));
      byte[] ciphertext = cipher.doFinal(plaintext);
      return new EncryptedData(
          Base64.getEncoder().encodeToString(ciphertext),
          Base64.getEncoder().encodeToString(iv)
      );
    } catch (Exception ex) {
      throw new CryptoException("Failed to encrypt data", ex);
    }
  }

  public byte[] decrypt(String ciphertextB64, String ivB64, byte[] dek) {
    try {
      byte[] ciphertext = Base64.getDecoder().decode(ciphertextB64);
      byte[] iv = Base64.getDecoder().decode(ivB64);
      Cipher cipher = Cipher.getInstance(ALGORITHM);
      cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dek, AES), new GCMParameterSpec(GCM_TAG_LENGTH, iv));
      return cipher.doFinal(ciphertext);
    } catch (Exception ex) {
      throw new CryptoException("Failed to decrypt data", ex);
    }
  }

  private byte[] generateIv() {
    byte[] iv = new byte[IV_LENGTH];
    SECURE_RANDOM.nextBytes(iv);
    return iv;
  }
}
