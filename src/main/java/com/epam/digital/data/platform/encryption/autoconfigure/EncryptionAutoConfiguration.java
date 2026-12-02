package com.epam.digital.data.platform.encryption.autoconfigure;

import com.epam.digital.data.platform.encryption.config.EncryptionProperties;
import com.epam.digital.data.platform.encryption.crypto.AesGcmEncryption;
import com.epam.digital.data.platform.encryption.crypto.DefaultEncryptor;
import com.epam.digital.data.platform.encryption.crypto.Encryptor;
import com.epam.digital.data.platform.encryption.keying.KeyProvider;
import com.epam.digital.data.platform.encryption.keying.vault.DekCache;
import com.epam.digital.data.platform.encryption.keying.vault.VaultKeyProvider;
import com.epam.digital.data.platform.encryption.keying.vault.VaultTransitClient;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.vault.core.VaultOperations;
import tools.jackson.databind.ObjectMapper;

@AutoConfiguration
@ConditionalOnProperty(prefix = "ddm.encryption", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(EncryptionProperties.class)
public class EncryptionAutoConfiguration {

  @Bean
  @ConditionalOnMissingBean
  public AesGcmEncryption aesGcmEncryption() {
    return new AesGcmEncryption();
  }

  @Bean
  @ConditionalOnMissingBean
  public Encryptor encryptor(KeyProvider keyProvider, AesGcmEncryption aesGcmEncryption) {
    return new DefaultEncryptor(keyProvider, aesGcmEncryption);
  }

  @Configuration
  @ConditionalOnClass(VaultOperations.class)
  @ConditionalOnProperty(prefix = "ddm.encryption", name = "key-provider",
      havingValue = "vault", matchIfMissing = true)
  static class VaultKeyProviderConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public DekCache dekCache(EncryptionProperties props) {
      return new DekCache(props.getDek().getCacheTtlMinutes());
    }

    @Bean
    @ConditionalOnMissingBean
    public VaultTransitClient vaultTransitClient(VaultOperations vaultOperations,
        EncryptionProperties props, ObjectMapper objectMapper) {
      return new VaultTransitClient(props.getVault(), vaultOperations, objectMapper);
    }

    @Bean
    @ConditionalOnMissingBean(KeyProvider.class)
    public KeyProvider keyProvider(VaultTransitClient vaultTransitClient, DekCache dekCache) {
      return new VaultKeyProvider(vaultTransitClient, dekCache);
    }
  }
}
