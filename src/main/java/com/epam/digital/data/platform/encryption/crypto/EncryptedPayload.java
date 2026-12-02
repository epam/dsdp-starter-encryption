package com.epam.digital.data.platform.encryption.crypto;

public record EncryptedPayload(String ciphertext, String iv, String wrappedDek, int dekVersion) {}
