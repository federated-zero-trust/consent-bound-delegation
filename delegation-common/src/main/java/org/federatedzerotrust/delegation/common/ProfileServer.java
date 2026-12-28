package org.federatedzerotrust.delegation.common;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The protocol core of the paper's profile, without any web framework.
 *
 * <p>Flow: the actor's client asks for the customer's approval of a list of operations
 * ({@link #authorize}); the customer approves them all at once on their own device with a passkey
 * that signs the hash of the consent context ({@link #approve}); the client collects a short-lived
 * approval token ({@link #pollCiba}); and exchanges it, together with the actor's identity, for a
 * session token that names exactly the approved operations ({@link #exchange}). The customer can
 * decline a request or end a session at any time ({@link #end}).
 *
 * <p>Who the customer is comes from the caller: the methods that take a {@code customer} for the
 * approval device expect an identity that the web layer has already authenticated (a signed-in
 * session), never a name typed into a form.
 *
 * <p>Properties the tests check: each approval and each approval token works once; an approval
 * token only works for the actor it names; a passkey assertion only covers the context it signed;
 * a customer can only see, approve, decline and end their own requests; unknown customers cannot be
 * told apart from known ones; the tenant policy applies on top of the approval and sets the use
 * limits.
 *
 * <p>Not covered yet: sender-constrained tokens (mTLS or DPoP), persistent storage, passkey
 * attestation checks at enrollment, and the typed operation algebra from the paper.
 */
public final class ProfileServer {

    /** Settings of one authorization server instance. */
    public record Config(
            String issuer,
            String resourceAudience,
            String rpId,
            String origin,
            long approvalTtlSeconds,
            long approvalTokenTtlSeconds,
            long delegatedTokenTtlSeconds,
            long pollIntervalSeconds) {
    }

    public record AuthResponse(String authReqId, long expiresIn, long interval, String bindingMessage,
                               String consentContext) {
    }

    /** What the customer's device shows and signs. The challenge is the consent context hash. */
    public record ApprovalView(String authReqId, String consentContext, String challenge, String bindingMessage,
                               long expiresAt, List<String> credentialIds) {
    }

    public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
    }

    /** An approved request that is still running, as the customer sees it. */
    public record SessionView(String authReqId, String consentContext, String bindingMessage, long endsAt,
                              boolean started) {
    }

    /** The record of one approval, kept as evidence. */
    public record Decision(String authReqId, String customer, String credentialId, String contextHash, long decidedAt) {
    }

    private enum State { PENDING, APPROVED, REDEEMED, DENIED, REVOKED }

    private static final class Request {
        final String id;
        final String actorId;
        final String customer;
        final ConsentContext context;
        final String canonical;
        final String hash;
        State state = State.PENDING;
        /** Until when an approved request can still be used, as far as the server knows. */
        long endsAt;

        Request(String id, String actorId, String customer, ConsentContext context) {
            this.id = id;
            this.actorId = actorId;
            this.customer = customer;
            this.context = context;
            this.canonical = context.canonicalJson();
            this.hash = ConsentContext.hashOf(canonical);
        }
    }

    private static final class Credential {
        final String id;
        final ECPublicKey key;
        long signCount;

        Credential(String id, ECPublicKey key) {
            this.id = id;
            this.key = key;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The most operations one approval can cover. */
    public static final int MAX_OPERATIONS = 10;

    private final Config config;
    private final TenantPolicy policy;
    private final Clock clock;
    private final KeyPair signingKey;
    private final String kid;

    private final Map<String, Request> requests = new HashMap<>();
    private final Map<String, String> idByHash = new HashMap<>();
    private final Map<String, List<Credential>> credentials = new HashMap<>();
    private final Map<String, Long> enrollChallenges = new HashMap<>();
    private final Set<String> usedApprovalTokens = new HashSet<>();
    private final List<Decision> decisions = new ArrayList<>();

    public ProfileServer(Config config, TenantPolicy policy, Clock clock) {
        this.config = config;
        this.policy = policy;
        this.clock = clock;
        this.signingKey = Es256.generate();
        this.kid = Es256.thumbprint((ECPublicKey) signingKey.getPublic());
    }

    // ---- keys -----------------------------------------------------------------------------------

    /** Public signing key as a JWK, for the resource servers. */
    public Map<String, Object> signingJwk() {
        return Es256.toJwk((ECPublicKey) signingKey.getPublic(), kid);
    }

    /** Finds the signing key by key id. Resource servers in the same process (tests) can use this. */
    public PublicKey keyById(String id) {
        return kid.equals(id) ? signingKey.getPublic() : null;
    }

    // ---- passkey enrollment ---------------------------------------------------------------------

    /**
     * Starts a passkey registration for a customer.
     *
     * <p>The {@code customer} is the identity the web layer has authenticated, so a signed-in customer
     * can only register passkeys for their own account. Not done yet: attestation checks, and a second
     * factor or recovery step before a new device is added.
     */
    public synchronized String enrollChallenge(String customer) {
        String challenge = randomId();
        enrollChallenges.put(challenge + "|" + normalize(customer), now() + 300);
        return challenge;
    }

    public synchronized void enroll(String customer, String challenge, String credentialId, byte[] spki,
                                    byte[] clientDataJson) {
        String key = challenge + "|" + normalize(customer);
        Long expires = enrollChallenges.remove(key);
        if (expires == null || now() >= expires) {
            throw new ProtocolException("invalid_request", "unknown or expired enrollment challenge");
        }
        try {
            WebAuthnAssertion.checkCreate(clientDataJson, challenge, config.origin());
            ECPublicKey publicKey = Es256.fromSpki(spki);
            credentials.computeIfAbsent(normalize(customer), k -> new ArrayList<>())
                    .add(new Credential(credentialId, publicKey));
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("invalid_request", e.getMessage());
        }
    }

    // ---- 1. request (CIBA-style) ----------------------------------------------------------------

    /**
     * The actor's client asks for the customer's approval of a list of operations. The tenant policy
     * must allow every one of them, and sets how often each may be used. The answer has the same
     * shape whether or not the customer exists.
     */
    public synchronized AuthResponse authorize(Actor actor, String customer, List<Operation> operations) {
        String subject = normalize(customer);
        if (subject.isEmpty()) {
            throw new ProtocolException("invalid_request", "login_hint is required");
        }
        if (subject.equalsIgnoreCase(actor.id())) {
            throw new ProtocolException("invalid_request", "an actor cannot act for themselves");
        }
        if (operations == null || operations.isEmpty() || operations.size() > MAX_OPERATIONS) {
            throw new ProtocolException("invalid_request", "between 1 and " + MAX_OPERATIONS + " operations are required");
        }
        if (new HashSet<>(operations).size() != operations.size()) {
            throw new ProtocolException("invalid_request", "the same operation is listed twice");
        }
        List<Grant> grants = new ArrayList<>();
        for (Operation operation : operations) {
            if (!policy.permits(actor.id(), operation)) {
                throw new ProtocolException("access_denied", "the tenant policy does not allow this operation");
            }
            grants.add(new Grant(operation, policy.maxUses(actor.id(), operation)));
        }
        long now = now();
        ConsentContext context = new ConsentContext(
                subject, actor.id(), grants, randomId(), now, now + config.approvalTtlSeconds());
        String id = randomId();
        Request request = new Request(id, actor.id(), subject, context);
        requests.put(id, request);
        idByHash.put(request.hash, id);
        return new AuthResponse(id, config.approvalTtlSeconds(), config.pollIntervalSeconds(),
                context.shortCode(), request.canonical);
    }

    // ---- 2. approval on the customer's device ---------------------------------------------------

    /** Requests waiting for this customer. Customers without a passkey have none, whatever was asked. */
    public synchronized List<ApprovalView> pendingFor(String customer) {
        String subject = normalize(customer);
        List<Credential> creds = credentials.get(subject);
        List<ApprovalView> out = new ArrayList<>();
        if (creds == null || creds.isEmpty()) {
            return out;
        }
        List<String> ids = creds.stream().map(c -> c.id).toList();
        long now = now();
        for (Request r : requests.values()) {
            if (r.customer.equals(subject) && r.state == State.PENDING && now < r.context.expiresAtEpochSeconds()) {
                out.add(new ApprovalView(r.id, r.canonical, r.hash, r.context.shortCode(),
                        r.context.expiresAtEpochSeconds(), ids));
            }
        }
        return out;
    }

    /** How many passkeys (devices) the authenticated customer has registered. */
    public synchronized int credentialCount(String customer) {
        return credentials.getOrDefault(normalize(customer), List.of()).size();
    }

    /**
     * The customer's passkey signs the consent context hash. The request is approved only when both
     * proofs hold: the caller is the signed-in customer the request is for, and the assertion is valid
     * for a passkey enrolled for that customer. A request for someone else gets the same answer as a
     * request that does not exist.
     *
     * @param customer the authenticated customer on whose device this happens
     */
    public synchronized Decision approve(String customer, String authReqId, String credentialId, byte[] authData,
                                         byte[] clientDataJson, byte[] signature) {
        Request r = requests.get(authReqId);
        if (r == null || !r.customer.equals(normalize(customer)) || r.state != State.PENDING
                || now() >= r.context.expiresAtEpochSeconds()) {
            throw new ProtocolException("invalid_request", "this request cannot be approved");
        }
        Credential credential = credentials.getOrDefault(r.customer, List.of()).stream()
                .filter(c -> c.id.equals(credentialId)).findFirst().orElse(null);
        if (credential == null) {
            throw new ProtocolException("invalid_assertion", "unknown passkey for this customer");
        }
        long newCount;
        try {
            newCount = WebAuthnAssertion.verifyGet(credential.key, r.hash, config.origin(), config.rpId(),
                    authData, clientDataJson, signature, credential.signCount);
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("invalid_assertion", e.getMessage());
        }
        credential.signCount = newCount;
        r.state = State.APPROVED;
        r.endsAt = now() + config.approvalTokenTtlSeconds() + config.delegatedTokenTtlSeconds();
        Decision decision = new Decision(r.id, r.customer, credential.id, r.hash, now());
        decisions.add(decision);
        return decision;
    }

    public synchronized List<Decision> decisions() {
        return List.copyOf(decisions);
    }

    /**
     * The customer declines a waiting request, or ends an approved one (even while the agent is
     * working). After this the agent cannot collect or exchange anything, and the resource server
     * refuses the session token once it has seen the revocation.
     *
     * @param customer the authenticated customer
     */
    public synchronized void end(String customer, String authReqId) {
        Request r = requests.get(authReqId);
        if (r == null || !r.customer.equals(normalize(customer))) {
            throw new ProtocolException("invalid_request", "this request cannot be ended");
        }
        switch (r.state) {
            case PENDING -> r.state = State.DENIED;
            case APPROVED, REDEEMED -> {
                if (now() >= r.endsAt) {
                    throw new ProtocolException("invalid_request", "this request cannot be ended");
                }
                r.state = State.REVOKED;
            }
            default -> throw new ProtocolException("invalid_request", "this request cannot be ended");
        }
    }

    /** The customer's approved requests that can still be used. */
    public synchronized List<SessionView> sessionsFor(String customer) {
        String subject = normalize(customer);
        long now = now();
        List<SessionView> out = new ArrayList<>();
        for (Request r : requests.values()) {
            if (r.customer.equals(subject) && (r.state == State.APPROVED || r.state == State.REDEEMED)
                    && now < r.endsAt) {
                out.add(new SessionView(r.id, r.canonical, r.context.shortCode(), r.endsAt,
                        r.state == State.REDEEMED));
            }
        }
        return out;
    }

    /**
     * Context hashes of sessions the customer ended and that could still be running. A resource
     * server refuses delegated tokens whose {@code ch} is in this list.
     */
    public synchronized List<String> revokedContextHashes() {
        long now = now();
        List<String> out = new ArrayList<>();
        for (Request r : requests.values()) {
            if (r.state == State.REVOKED && now < r.endsAt) {
                out.add(r.hash);
            }
        }
        return out;
    }

    // ---- 3. approval token (CIBA poll) ----------------------------------------------------------

    /**
     * The actor's client collects the result. An approved request yields one approval token, once,
     * that names the customer (sub), the actor (may_act) and the context hash (ch).
     */
    public synchronized TokenResponse pollCiba(Actor actor, String authReqId) {
        Request r = requests.get(authReqId);
        if (r == null || !r.actorId.equals(actor.id())) {
            throw new ProtocolException("invalid_grant", "unknown or used request");
        }
        long now = now();
        if (r.state == State.REDEEMED || r.state == State.REVOKED) {
            throw new ProtocolException("invalid_grant", "unknown or used request");
        }
        if (r.state == State.DENIED) {
            throw new ProtocolException("access_denied", "the customer declined the request");
        }
        if (now >= r.context.expiresAtEpochSeconds()) {
            throw new ProtocolException("expired_token", "the request expired");
        }
        if (r.state == State.PENDING) {
            throw new ProtocolException("authorization_pending", "the customer has not approved yet");
        }
        r.state = State.REDEEMED;
        long exp = now + config.approvalTokenTtlSeconds();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", config.issuer());
        claims.put("sub", r.customer);
        claims.put("aud", config.issuer());
        claims.put("iat", now);
        claims.put("exp", exp);
        claims.put("jti", randomId());
        claims.put("may_act", Map.of("sub", r.actorId));
        claims.put("ch", r.hash);
        return new TokenResponse(Jwt.sign(claims, signingKey.getPrivate(), kid, "st+jwt"), "N_A",
                config.approvalTokenTtlSeconds());
    }

    // ---- 4. token exchange (RFC 8693) -----------------------------------------------------------

    /**
     * Exchanges the approval token for the session token. The actor is the one named in
     * {@code may_act}, and the token lists the hash and the use limit of each approved operation.
     */
    public synchronized TokenResponse exchange(Actor actor, String approvalToken) {
        Map<String, Object> c;
        try {
            Jwt.Parsed parsed = Jwt.verify(approvalToken, this::keyById);
            if (!"st+jwt".equals(parsed.header().get("typ"))) {
                throw new IllegalArgumentException("wrong token type");
            }
            c = parsed.claims();
        } catch (IllegalArgumentException e) {
            throw invalidGrant();
        }
        long now = now();
        if (!config.issuer().equals(c.get("iss")) || !config.issuer().equals(c.get("aud"))
                || !(c.get("exp") instanceof Long exp) || now >= exp
                || !(c.get("jti") instanceof String jti) || !(c.get("ch") instanceof String ch)
                || !(c.get("sub") instanceof String subject)
                || !(c.get("may_act") instanceof Map<?, ?> mayAct)) {
            throw invalidGrant();
        }
        // The actor binding is checked before the token is consumed, so a thief cannot burn it.
        if (!actor.id().equals(mayAct.get("sub"))) {
            throw invalidGrant();
        }
        Request r = requests.get(idByHash.get(ch));
        if (r == null || !r.customer.equals(subject) || !r.actorId.equals(actor.id())
                || r.state != State.REDEEMED) {
            throw invalidGrant();
        }
        if (!usedApprovalTokens.add(jti)) {
            throw invalidGrant();
        }
        for (Grant g : r.context.grants()) {
            if (!policy.permits(actor.id(), g.operation())) {
                throw new ProtocolException("access_denied", "the tenant policy does not allow this operation");
            }
        }
        long dtExp = now + config.delegatedTokenTtlSeconds();
        r.endsAt = dtExp;
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", config.issuer());
        claims.put("sub", r.customer);
        claims.put("aud", config.resourceAudience());
        claims.put("iat", now);
        claims.put("exp", dtExp);
        claims.put("jti", randomId());
        claims.put("azp", actor.clientId());
        claims.put("act", Map.of("sub", actor.id()));
        claims.put("ch", r.hash);
        List<Object> ops = new ArrayList<>();
        for (Grant g : r.context.grants()) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("resource", g.operation().resource());
            entry.put("action", g.operation().action());
            entry.put("op_hash", DelegatedTokenValidator.opHash(g.operation()));
            entry.put("max_uses", g.maxUses());
            ops.add(entry);
        }
        claims.put("ops", ops);
        return new TokenResponse(Jwt.sign(claims, signingKey.getPrivate(), kid, "at+jwt"), "Bearer",
                config.delegatedTokenTtlSeconds());
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static ProtocolException invalidGrant() {
        return new ProtocolException("invalid_grant", "the approval token is not valid for this exchange");
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }

    private static String normalize(String customer) {
        return customer == null ? "" : customer.trim().toLowerCase(Locale.ROOT);
    }

    private static String randomId() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** For tests that need to read bytes the same way the server does. */
    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
