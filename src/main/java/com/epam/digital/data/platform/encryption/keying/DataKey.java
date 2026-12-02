package com.epam.digital.data.platform.encryption.keying;

public record DataKey(byte[] plaintextDek, String wrappedDek, int version) {

  public DataKey {
    plaintextDek = plaintextDek == null ? null : plaintextDek.clone();
  }

  @Override
  public byte[] plaintextDek() {
    return plaintextDek == null ? null : plaintextDek.clone();
  }
}
