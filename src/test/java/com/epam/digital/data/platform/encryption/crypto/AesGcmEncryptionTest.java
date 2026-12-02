/*
 * Copyright 2026 EPAM Systems.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package com.epam.digital.data.platform.encryption.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.epam.digital.data.platform.encryption.exception.CryptoException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AesGcmEncryptionTest {

  private static final byte[] DEK = new byte[32];

  private AesGcmEncryption aesGcm;

  @BeforeEach
  void setUp() {
    new SecureRandom().nextBytes(DEK);
    aesGcm = new AesGcmEncryption();
  }

  @Test
  void encrypt_producesNonEmptyCiphertextAndIv() {
    var result = aesGcm.encrypt("hello".getBytes(StandardCharsets.UTF_8), DEK);

    assertThat(result.ciphertext()).isNotBlank();
    assertThat(result.iv()).isNotBlank();
  }

  @Test
  void decrypt_recoversOriginalPayload() {
    var plaintext = "sensitive data".getBytes(StandardCharsets.UTF_8);
    var encrypted = aesGcm.encrypt(plaintext, DEK);

    assertThat(aesGcm.decrypt(encrypted.ciphertext(), encrypted.iv(), DEK)).isEqualTo(plaintext);
  }

  @Test
  void encrypt_generatesFreshIvOnEachCall() {
    var first = aesGcm.encrypt("x".getBytes(StandardCharsets.UTF_8), DEK);
    var second = aesGcm.encrypt("x".getBytes(StandardCharsets.UTF_8), DEK);

    assertThat(first.iv()).isNotEqualTo(second.iv());
  }

  @Test
  void decrypt_tamperedCiphertext_throwsCryptoException() {
    var encrypted = aesGcm.encrypt("secret".getBytes(StandardCharsets.UTF_8), DEK);
    var tampered = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

    assertThatThrownBy(() -> aesGcm.decrypt(tampered, encrypted.iv(), DEK))
        .isInstanceOf(CryptoException.class);
  }
}
