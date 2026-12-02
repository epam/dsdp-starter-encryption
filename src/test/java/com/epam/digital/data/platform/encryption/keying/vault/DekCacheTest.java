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

import com.epam.digital.data.platform.encryption.keying.DataKey;
import org.junit.jupiter.api.Test;

class DekCacheTest {

  @Test
  void get_returnsNull_whenCacheIsEmpty() {
    assertThat(new DekCache(10).get()).isNull();
  }

  @Test
  void get_returnsDataKey_whenWithinTtl() {
    var cache = new DekCache(10);
    cache.put(new DataKey(new byte[]{1, 2, 3}, "vault:v1:wrapped", 1));

    var result = cache.get();

    assertThat(result).isNotNull();
    assertThat(result.wrappedDek()).isEqualTo("vault:v1:wrapped");
  }

  @Test
  void get_returnsNull_afterTtlExpiry() throws InterruptedException {
    var cache = new DekCache(0);
    cache.put(new DataKey(new byte[]{1}, "vault:v1:x", 1));

    Thread.sleep(10);

    assertThat(cache.get()).isNull();
  }

  @Test
  void get_returnsDefensiveCopy_soCallerCannotMutateCache() {
    var cache = new DekCache(10);
    cache.put(new DataKey(new byte[]{10, 20, 30}, "wrapped", 1));

    var bytes = cache.get().plaintextDek();
    bytes[0] = (byte) 0xFF;

    assertThat(cache.get().plaintextDek()[0]).isEqualTo((byte) 10);
  }

  @Test
  void put_overwritesPreviousEntry() {
    var cache = new DekCache(10);
    cache.put(new DataKey(new byte[]{1}, "vault:v1:old", 1));
    cache.put(new DataKey(new byte[]{2}, "vault:v1:new", 2));

    assertThat(cache.get().wrappedDek()).isEqualTo("vault:v1:new");
  }
}
