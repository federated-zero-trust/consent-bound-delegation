package org.federatedzerotrust.delegation.common;

/** An OAuth-style error: a code such as {@code invalid_grant} plus a short description. */
public final class ProtocolException extends RuntimeException {

    private final String error;

    public ProtocolException(String error, String description) {
        super(description);
        this.error = error;
    }

    public String error() {
        return error;
    }
}
