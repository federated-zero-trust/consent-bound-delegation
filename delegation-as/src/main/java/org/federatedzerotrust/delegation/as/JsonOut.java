package org.federatedzerotrust.delegation.as;

import java.util.List;
import java.util.Map;
import org.federatedzerotrust.delegation.common.CanonicalJson;

/** Writes Map, List, String, Long and Boolean values as JSON, which the shared canonical writer does not do for lists. */
final class JsonOut {

    private JsonOut() {
    }

    static String write(Object value) {
        if (value instanceof List<?> list) {
            StringBuilder sb = new StringBuilder("[");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(write(list.get(i)));
            }
            return sb.append(']').toString();
        }
        if (value instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(CanonicalJson.write(String.valueOf(e.getKey()))).append(':').append(write(e.getValue()));
            }
            return sb.append('}').toString();
        }
        return CanonicalJson.write(value);
    }
}
