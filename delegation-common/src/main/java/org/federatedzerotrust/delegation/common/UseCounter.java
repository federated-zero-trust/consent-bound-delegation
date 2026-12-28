package org.federatedzerotrust.delegation.common;

import java.time.Clock;
import java.util.HashMap;
import java.util.Map;

/**
 * Counts how often each approved operation of a delegated token has been used. The resource server
 * keeps one, so a session can allow an operation a limited number of times.
 *
 * <p>In memory and per instance. With several resource servers the counts must be shared.
 */
public final class UseCounter {

    private record Entry(int used, long expiresAt) {
    }

    private final Map<String, Entry> entries = new HashMap<>();
    private final Clock clock;

    public UseCounter(Clock clock) {
        this.clock = clock;
    }

    /**
     * Counts one authorized attempt.
     *
     * @param maxUses {@link Grant#UNLIMITED} (0) always succeeds and stores nothing
     * @return false when the limit for this operation in this session is already reached
     */
    public synchronized boolean tryUse(String tokenId, String opHash, int maxUses, long expiresAtEpochSeconds) {
        if (maxUses == Grant.UNLIMITED) {
            return true;
        }
        prune();
        String key = tokenId + "|" + opHash;
        Entry e = entries.getOrDefault(key, new Entry(0, expiresAtEpochSeconds));
        if (e.used() >= maxUses) {
            return false;
        }
        entries.put(key, new Entry(e.used() + 1, e.expiresAt()));
        return true;
    }

    /** Gives back one use, for an attempt that failed because of the server and not the agent. */
    public synchronized void release(String tokenId, String opHash) {
        String key = tokenId + "|" + opHash;
        Entry e = entries.get(key);
        if (e != null && e.used() > 0) {
            entries.put(key, new Entry(e.used() - 1, e.expiresAt()));
        }
    }

    public synchronized int used(String tokenId, String opHash) {
        Entry e = entries.get(tokenId + "|" + opHash);
        return e == null ? 0 : e.used();
    }

    private void prune() {
        long now = clock.instant().getEpochSecond();
        entries.values().removeIf(e -> e.expiresAt() < now);
    }
}
