package com.epam.digital.data.platform.encryption.keying.vault;

import com.epam.digital.data.platform.encryption.keying.DataKey;
import java.time.Instant;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import lombok.extern.slf4j.Slf4j;

@Slf4j
public class DekCache {

  private record CachedEntry(DataKey dataKey, Instant createdAt) {}

  private final int cacheTtlMinutes;
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
  private volatile CachedEntry entry;

  public DekCache(int cacheTtlMinutes) {
    this.cacheTtlMinutes = cacheTtlMinutes;
  }

  public DataKey get() {
    lock.readLock().lock();
    try {
      if (entry == null || isExpired(entry)) {
        return null;
      }
      return entry.dataKey();
    } finally {
      lock.readLock().unlock();
    }
  }

  public void put(DataKey dataKey) {
    lock.writeLock().lock();
    try {
      entry = new CachedEntry(dataKey, Instant.now());
      log.info("DEK cached, version: {}", dataKey.version());
    } finally {
      lock.writeLock().unlock();
    }
  }

  private boolean isExpired(CachedEntry e) {
    return Instant.now().isAfter(e.createdAt().plusSeconds(cacheTtlMinutes * 60L));
  }
}
