package org.federatedzerotrust.delegation.common;

/** Constants that identify this delegation profile. */
public final class Profile {

    /** Custom RAR (RFC 9396) authorization_details type used by the profile. */
    public static final String RAR_TYPE = "human_actor_delegation";

    /** Human-readable profile name, shown by the demo endpoints. */
    public static final String NAME = "consent-bound-human-delegation (demo)";

    private Profile() {
    }
}
