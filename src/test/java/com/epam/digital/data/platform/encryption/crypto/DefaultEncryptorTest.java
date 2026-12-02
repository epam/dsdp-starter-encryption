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
import static org.mockito.Mockito.when;

import com.epam.digital.data.platform.encryption.keying.DataKey;
import com.epam.digital.data.platform.encryption.keying.KeyProvider;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class DefaultEncryptorTest {

  @Mock private KeyProvider keyProvider;

  private final AesGcmEncryption aesGcm = new AesGcmEncryption();
  private DefaultEncryptor encryptor;

  private byte[] dek;
  private DataKey dataKey;

  @BeforeEach
  void setUp() {
    encryptor = new DefaultEncryptor(keyProvider, aesGcm);
    dek = new byte[32];
    new SecureRandom().nextBytes(dek);
    dataKey = new DataKey(dek, "vault:v1:wrapped", 2);
  }

  @Test
  void encrypt_returnsPayloadWithAllFields() {
    when(keyProvider.getDataKey()).thenReturn(dataKey);

    var payload = encryptor.encrypt("hello".getBytes(StandardCharsets.UTF_8));

    assertThat(payload.ciphertext()).isNotBlank();
    assertThat(payload.iv()).isNotBlank();
    assertThat(payload.wrappedDek()).isEqualTo("vault:v1:wrapped");
    assertThat(payload.dekVersion()).isEqualTo(2);
  }

  @Test
  void decrypt_returnsOriginalBytes() {
    when(keyProvider.getDataKey()).thenReturn(dataKey);
    when(keyProvider.decryptDataKey("vault:v1:wrapped")).thenReturn(dek);

    var plaintext = "sensitive payload".getBytes(StandardCharsets.UTF_8);
    var payload = encryptor.encrypt(plaintext);

    assertThat(encryptor.decrypt(payload)).isEqualTo(plaintext);
  }
}
