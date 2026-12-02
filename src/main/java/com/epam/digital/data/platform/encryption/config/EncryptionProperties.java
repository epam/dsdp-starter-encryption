package com.epam.digital.data.platform.encryption.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Data
@ConfigurationProperties(prefix = "ddm.encryption")
public class EncryptionProperties {

  private boolean enabled;
  private boolean searchable;
  private String tableName;
  private String keyProvider = "vault";
  private Vault vault = new Vault();
  private Dek dek = new Dek();

  @Data
  public static class Vault {
    private String path;
    private Transit transit = new Transit();

    @Data
    public static class Transit {
      private String keyName;
    }
  }

  @Data
  public static class Dek {
    private int cacheTtlMinutes = 10;
  }
}
