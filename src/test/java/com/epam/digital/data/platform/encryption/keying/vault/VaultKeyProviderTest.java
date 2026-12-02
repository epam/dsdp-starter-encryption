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

package com.epam.digital.data.platform.encryption.keying.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.epam.digital.data.platform.encryption.exception.VaultException;
import com.epam.digital.data.platform.encryption.keying.DataKey;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.databind.json.JsonMapper;

@ExtendWith(MockitoExtension.class)
class VaultKeyProviderTest {

  private static final String WRAPPED_DEK = "vault:v1:abc";
  private static final byte[] PLAINTEXT_DEK = new byte[32];
  private static final String PLAINTEXT_B64 = Base64.getEncoder().encodeToString(PLAINTEXT_DEK);

  @Mock private VaultTransitClient vaultClient;
  @Mock private DekCache dekCache;

  private VaultKeyProvider keyProvider;

  @BeforeEach
  void setUp() {
    keyProvider = new VaultKeyProvider(vaultClient, dekCache);
  }

  @Test
  void getDataKey_returnsCached_whenPresent() {
    var cached = new DataKey(PLAINTEXT_DEK, WRAPPED_DEK, 1);
    when(dekCache.get()).thenReturn(cached);

    assertThat(keyProvider.getDataKey()).isSameAs(cached);
    verify(vaultClient, never()).generateDataKey();
  }

  @Test
  void getDataKey_fetchesFromVault_whenCacheMiss() throws Exception {
    var mapper = JsonMapper.builder().build();
    var node = mapper.createObjectNode();
    node.put("plaintext", PLAINTEXT_B64);
    node.put("ciphertext", WRAPPED_DEK);
    node.put("key_version", 1);

    when(dekCache.get()).thenReturn(null, null);
    when(vaultClient.generateDataKey()).thenReturn(node);

    var result = keyProvider.getDataKey();

    assertThat(result.wrappedDek()).isEqualTo(WRAPPED_DEK);
    verify(dekCache).put(any(DataKey.class));
  }

  @Test
  void getDataKey_throwsVaultException_whenResponseMissingFields() {
    when(dekCache.get()).thenReturn(null, null);
    when(vaultClient.generateDataKey()).thenReturn(JsonMapper.builder().build().createObjectNode());

    assertThatThrownBy(() -> keyProvider.getDataKey())
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("Invalid Vault datakey response structure");
  }

  @Test
  void decryptDataKey_returnsCachedPlaintext_whenWrappedDekMatches() {
    when(dekCache.get()).thenReturn(new DataKey(PLAINTEXT_DEK, WRAPPED_DEK, 1));

    assertThat(keyProvider.decryptDataKey(WRAPPED_DEK)).isEqualTo(PLAINTEXT_DEK);
    verify(vaultClient, never()).decryptDataKey(any());
  }

  @Test
  void decryptDataKey_fetchesFromVault_whenWrappedDekDoesNotMatch() {
    var mapper = JsonMapper.builder().build();
    var node = mapper.createObjectNode();
    node.put("plaintext", PLAINTEXT_B64);

    when(dekCache.get()).thenReturn(null);
    when(vaultClient.decryptDataKey("vault:v1:other")).thenReturn(node);

    assertThat(keyProvider.decryptDataKey("vault:v1:other")).isEqualTo(PLAINTEXT_DEK);
  }

  @Test
  void decryptDataKey_throwsVaultException_whenResponseMissingPlaintext() {
    when(dekCache.get()).thenReturn(null);
    when(vaultClient.decryptDataKey(WRAPPED_DEK))
        .thenReturn(JsonMapper.builder().build().createObjectNode());

    assertThatThrownBy(() -> keyProvider.decryptDataKey(WRAPPED_DEK))
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("Invalid Vault decrypt response");
  }
}
