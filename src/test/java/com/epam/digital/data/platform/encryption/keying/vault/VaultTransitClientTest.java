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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import com.epam.digital.data.platform.encryption.config.EncryptionProperties;
import com.epam.digital.data.platform.encryption.exception.VaultException;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.ResourceAccessException;
import tools.jackson.databind.json.JsonMapper;

@ExtendWith(MockitoExtension.class)
class VaultTransitClientTest {

  private static final String VAULT_PATH = "transit";
  private static final String KEY_NAME = "enc-key";
  private static final String DATAKEY_PATH = VAULT_PATH + "/datakey/plaintext/" + KEY_NAME;
  private static final String DECRYPT_PATH = VAULT_PATH + "/decrypt/" + KEY_NAME;

  @Mock private VaultOperations vaultOperations;

  private VaultTransitClient client;

  @BeforeEach
  void setUp() {
    var vaultConfig = new EncryptionProperties.Vault();
    vaultConfig.setPath(VAULT_PATH);
    var transit = new EncryptionProperties.Vault.Transit();
    transit.setKeyName(KEY_NAME);
    vaultConfig.setTransit(transit);
    client = new VaultTransitClient(vaultConfig, vaultOperations, JsonMapper.builder().build());
  }

  @Test
  void generateDataKey_returnsJsonNode_whenVaultResponds() {
    when(vaultOperations.write(eq(DATAKEY_PATH), any()))
        .thenReturn(vaultResponse(Map.of("plaintext", "dGVzdA==", "ciphertext", "vault:v1:abc", "key_version", 1)));

    var result = client.generateDataKey();

    assertThat(result.get("ciphertext").asText()).isEqualTo("vault:v1:abc");
  }

  @Test
  void generateDataKey_throwsVaultException_whenResponseIsNull() {
    when(vaultOperations.write(eq(DATAKEY_PATH), any())).thenReturn(null);

    assertThatThrownBy(() -> client.generateDataKey())
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("datakey generation");
  }

  @Test
  void generateDataKey_throwsVaultException_onHttp5xx() {
    when(vaultOperations.write(eq(DATAKEY_PATH), any())).thenThrow(HttpServerErrorException.class);

    assertThatThrownBy(() -> client.generateDataKey())
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("datakey generation failed");
  }

  @Test
  void generateDataKey_throwsVaultException_onNetworkError() {
    when(vaultOperations.write(eq(DATAKEY_PATH), any()))
        .thenThrow(new ResourceAccessException("timeout"));

    assertThatThrownBy(() -> client.generateDataKey())
        .isInstanceOf(VaultException.class)
        .cause().isInstanceOf(ResourceAccessException.class);
  }

  @Test
  void decryptDataKey_returnsJsonNode_whenVaultResponds() {
    when(vaultOperations.write(eq(DECRYPT_PATH), any()))
        .thenReturn(vaultResponse(Map.of("plaintext", "decrypted==")));

    var result = client.decryptDataKey("vault:v1:wrapped");

    assertThat(result.get("plaintext").asText()).isEqualTo("decrypted==");
  }

  @Test
  void decryptDataKey_throwsVaultException_whenResponseIsNull() {
    when(vaultOperations.write(eq(DECRYPT_PATH), any())).thenReturn(null);

    assertThatThrownBy(() -> client.decryptDataKey("vault:v1:wrapped"))
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("decrypt");
  }

  @Test
  void decryptDataKey_throwsVaultException_onHttp5xx() {
    when(vaultOperations.write(eq(DECRYPT_PATH), any())).thenThrow(HttpServerErrorException.class);

    assertThatThrownBy(() -> client.decryptDataKey("vault:v1:wrapped"))
        .isInstanceOf(VaultException.class)
        .hasMessageContaining("decrypt failed");
  }

  private static VaultResponse vaultResponse(Map<String, Object> data) {
    var r = new VaultResponse();
    r.setData(data);
    return r;
  }
}
