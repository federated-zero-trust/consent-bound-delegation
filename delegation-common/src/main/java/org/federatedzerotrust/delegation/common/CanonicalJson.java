package org.federatedzerotrust.delegation.common;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Minimal canonical JSON writer in the spirit of RFC 8785 (JCS).
 *
 * <p>Supports String, Long, Integer, Boolean, List and Map (string keys) values. Object members are
 * sorted by key in UTF-16 code unit order, no whitespace is emitted, and strings use the
 * ECMAScript escaping that JCS prescribes. Floating-point numbers are intentionally unsupported.
 *
 * <p>TODO: replace with a full JCS library before any claim of RFC 8785 conformance.
 */
public final class CanonicalJson {

    private CanonicalJson() {
    }

    public static String write(Object value) {
        StringBuilder sb = new StringBuilder();
        append(sb, value);
        return sb.toString();
    }

    private static void append(StringBuilder sb, Object value) {
        switch (value) {
            case null -> throw new IllegalArgumentException("null values are not allowed");
            case String s -> appendString(sb, s);
            case Long l -> sb.append(l.longValue());
            case Integer i -> sb.append(i.intValue());
            case Boolean b -> sb.append(b.booleanValue());
            case Map<?, ?> m -> appendObject(sb, m);
            case List<?> list -> appendArray(sb, list);
            default -> throw new IllegalArgumentException("unsupported type: " + value.getClass().getName());
        }
    }

    private static void appendArray(StringBuilder sb, List<?> list) {
        sb.append('[');
        boolean first = true;
        for (Object item : list) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            append(sb, item);
        }
        sb.append(']');
    }

    private static void appendObject(StringBuilder sb, Map<?, ?> map) {
        TreeMap<String, Object> sorted = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getKey() instanceof String key)) {
                throw new IllegalArgumentException("object keys must be strings");
            }
            sorted.put(key, e.getValue());
        }
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Object> e : sorted.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            appendString(sb, e.getKey());
            sb.append(':');
            append(sb, e.getValue());
        }
        sb.append('}');
    }

    private static void appendString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }
}
