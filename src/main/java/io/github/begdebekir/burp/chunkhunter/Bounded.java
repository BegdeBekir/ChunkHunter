package io.github.begdebekir.burp.chunkhunter;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Size-capped, thread-safe collections for state that lives as long as the extension. When full, the least recently
 * used entry is dropped, so memory stays bounded on very large projects. Only small strings are stored in them.
 */
final class Bounded {
    private Bounded() {}

    /** A synchronized LRU map holding at most {@code max} entries. */
    static <K, V> Map<K, V> map(int max) {
        return Collections.synchronizedMap(new LinkedHashMap<K, V>(16, 0.75f, true) {
            private static final long serialVersionUID = 1L;

            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > max;
            }
        });
    }

    /** A synchronized LRU set holding at most {@code max} elements. */
    static <E> Set<E> set(int max) {
        return Collections.newSetFromMap(Bounded.<E, Boolean>map(max));
    }
}
