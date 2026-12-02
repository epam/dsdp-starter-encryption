package com.epam.digital.data.platform.encryption.keying.vault;

import com.epam.digital.data.platform.encryption.config.EncryptionProperties;
import com.epam.digital.data.platform.encryption.exception.VaultException;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.support.VaultResponse;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Slf4j
@RequiredArgsConstructor
public class VaultTransitClient {

  private final EncryptionProperties.Vault vaultConfig;
  private final VaultOperations vaultOperations;
  private final ObjectMapper objectMapper;

  /**
   * Calls Vault Transit datakey/plaintext endpoint to generate a new DEK.
   */
  public JsonNode generateDataKey() {
    String path = String.format("%s/datakey/plaintext/%s",
        vaultConfig.getPath(),
        vaultConfig.getTransit().getKeyName());
    try {
      VaultResponse response = vaultOperations.write(path, Map.of());
      if (response == null || response.getData() == null) {
        throw new VaultException("Vault datakey generation returned no data");
      }
      return objectMapper.valueToTree(response.getData());
    } catch (VaultException ex) {
      throw ex;
    } catch (Exception ex) {
      log.error("Failed to generate datakey from Vault", ex);
      throw new VaultException("Vault datakey generation failed", ex);
    }
  }

  /**
   * Calls Vault Transit decrypt endpoint to unwrap a wrapped DEK.
   */
  public JsonNode decryptDataKey(String ciphertext) {
    String path = String.format("%s/decrypt/%s",
        vaultConfig.getPath(),
        vaultConfig.getTransit().getKeyName());
    try {
      VaultResponse response = vaultOperations.write(path, Map.of("ciphertext", ciphertext));
      if (response == null || response.getData() == null) {
        throw new VaultException("Vault decrypt returned no data");
      }
      return objectMapper.valueToTree(response.getData());
    } catch (VaultException ex) {
      throw ex;
    } catch (Exception ex) {
      log.error("Failed to decrypt datakey from Vault", ex);
      throw new VaultException("Vault decrypt failed", ex);
    }
  }
}
