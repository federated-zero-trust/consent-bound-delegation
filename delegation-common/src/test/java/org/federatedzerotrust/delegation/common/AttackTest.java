package org.federatedzerotrust.delegation.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The happy path and the attack scenarios of docs/EVIDENCE.md, run against the protocol core with
 * a simulated passkey. No identity provider, network or browser is needed.
 */
class AttackTest {

    static final String ISSUER = "http://localhost:8084";
    static final String RS = "resource-server";
    static final String ORIGIN = "http://localhost:8082";
    static final String RP_ID = "localhost";

    static final class TestClock extends Clock {
        private Instant now = Instant.parse("2026-12-26T12:00:00Z");

        void advance(long seconds) {
            now = now.plusSeconds(seconds);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    /** A software stand-in for the customer's passkey. */
    static final class TestPasskey {
        final KeyPair pair = Es256.generate();
        final String credentialId = Es256.b64(Es256.sha256(pair.getPublic().getEncoded()));
        int counter = 1;

        byte[] spki() {
            return pair.getPublic().getEncoded();
        }

        byte[] createClientData(String challenge, String origin) {
            return json("webauthn.create", challenge, origin);
        }

        /** @return {authData, clientData, signature} */
        byte[][] assertion(String challenge, String origin, String rpId, int flags) {
            byte[] clientData = json("webauthn.get", challenge, origin);
            byte[] rpHash = Es256.sha256(rpId.getBytes(StandardCharsets.UTF_8));
            byte[] authData = new byte[37];
            System.arraycopy(rpHash, 0, authData, 0, 32);
            authData[32] = (byte) flags;
            int c = counter++;
            authData[33] = (byte) (c >>> 24);
            authData[34] = (byte) (c >>> 16);
            authData[35] = (byte) (c >>> 8);
            authData[36] = (byte) c;
            byte[] clientHash = Es256.sha256(clientData);
            byte[] signed = new byte[authData.length + clientHash.length];
            System.arraycopy(authData, 0, signed, 0, authData.length);
            System.arraycopy(clientHash, 0, signed, authData.length, clientHash.length);
            try {
                Signature sig = Signature.getInstance("SHA256withECDSA");
                sig.initSign(pair.getPrivate());
                sig.update(signed);
                return new byte[][] {authData, clientData, sig.sign()};
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        private static byte[] json(String type, String challenge, String origin) {
            return ("{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin
                    + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
        }
    }

    TestClock clock;
    ProfileServer server;
    TestPasskey alicePasskey;
    Actor sam;
    Operation changeEmail;

    @BeforeEach
    void setUp() {
        clock = new TestClock();
        server = new ProfileServer(
                new ProfileServer.Config(ISSUER, RS, RP_ID, ORIGIN, 300, 300, 120, 2),
                RuleTenantPolicy.demo(), clock);
        alicePasskey = new TestPasskey();
        enroll("alice", alicePasskey);
        sam = new Actor("sam", "support-console");
        changeEmail = new Operation("/api/customers/alice/email", "PATCH", Map.of("email", "new@example.org"));
    }

    void enroll(String customer, TestPasskey passkey) {
        String challenge = server.enrollChallenge(customer);
        server.enroll(customer, challenge, passkey.credentialId, passkey.spki(),
                passkey.createClientData(challenge, ORIGIN));
    }

    ProfileServer.AuthResponse request(Actor actor, String customer, Operation... operations) {
        return server.authorize(actor, customer, List.of(operations));
    }

    ProfileServer.Decision approve(ProfileServer.AuthResponse req, TestPasskey passkey) {
        String challenge = ConsentContext.hashOf(req.consentContext());
        byte[][] a = passkey.assertion(challenge, ORIGIN, RP_ID, 0x05);
        return server.approve("alice", req.authReqId(), passkey.credentialId, a[0], a[1], a[2]);
    }

    /** A complete, honest run up to the approval token. */
    String approvalToken() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        approve(req, alicePasskey);
        return server.pollCiba(sam, req.authReqId()).accessToken();
    }

    DelegatedTokenValidator rsValidator() {
        return new DelegatedTokenValidator(ISSUER, RS, server::keyById, clock);
    }

    static String errorOf(Runnable r) {
        return assertThrows(ProtocolException.class, r::run).error();
    }

    // ---- happy path -----------------------------------------------------------------------------

    @Test
    void honestRunProducesATokenBoundToTheApprovedOperations() {
        String st = approvalToken();
        String dt = server.exchange(sam, st).accessToken();
        DelegatedTokenValidator.Validated v = rsValidator().validate(dt);
        assertEquals("alice", v.customer());
        assertEquals("sam", v.actor());
        assertEquals(1, v.ops().size());
        assertEquals(3, v.find(DelegatedTokenValidator.opHash(changeEmail)).maxUses());
        assertEquals(1, server.decisions().size());
        assertEquals(alicePasskey.credentialId, server.decisions().get(0).credentialId());
    }

    // ---- attacks on the approval ----------------------------------------------------------------

    @Test
    void a1_approvalTokenCannotBeExchangedTwice() {
        String st = approvalToken();
        server.exchange(sam, st);
        assertEquals("invalid_grant", errorOf(() -> server.exchange(sam, st)));
    }

    @Test
    void a2_theTokenCannotBeUsedByAnotherActorAndTheRightActorKeepsIt() {
        String st = approvalToken();
        Actor mallory = new Actor("mallory", "support-console");
        assertEquals("invalid_grant", errorOf(() -> server.exchange(mallory, st)));
        // A failed attempt by someone else must not burn the token for the real actor.
        assertTrue(server.exchange(sam, st).accessToken().length() > 20);
    }

    @Test
    void a3_theDelegatedTokenCoversOnlyTheApprovedOperations() {
        DelegatedTokenValidator.Validated v = rsValidator().validate(server.exchange(sam, approvalToken()).accessToken());
        Operation other = new Operation("/api/customers/alice/email", "PATCH", Map.of("email", "attacker@evil.org"));
        Operation delete = new Operation("/api/customers/alice", "DELETE", Map.of());
        Operation otherCustomer = new Operation("/api/customers/bob/email", "PATCH", Map.of("email", "new@example.org"));
        assertNull(v.find(DelegatedTokenValidator.opHash(other)));
        assertNull(v.find(DelegatedTokenValidator.opHash(delete)));
        assertNull(v.find(DelegatedTokenValidator.opHash(otherCustomer)));
        assertNotNull(v.find(DelegatedTokenValidator.opHash(changeEmail)));
    }

    @Test
    void a4_noApprovalNoToken() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        assertEquals("authorization_pending", errorOf(() -> server.pollCiba(sam, req.authReqId())));
    }

    @Test
    void a5_aPasskeySignatureForAnotherRequestIsRejected() {
        ProfileServer.AuthResponse first = request(sam, "alice", changeEmail);
        ProfileServer.AuthResponse second = request(sam, "alice",
                new Operation("/api/customers/alice/email", "PATCH", Map.of("email", "other@example.org")));
        byte[][] forFirst = alicePasskey.assertion(ConsentContext.hashOf(first.consentContext()), ORIGIN, RP_ID, 0x05);
        assertEquals("invalid_assertion", errorOf(() ->
                server.approve("alice", second.authReqId(), alicePasskey.credentialId, forFirst[0], forFirst[1], forFirst[2])));
    }

    @Test
    void a6_aPasskeyThatIsNotEnrolledForTheCustomerIsRejected() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        TestPasskey attacker = new TestPasskey();
        assertEquals("invalid_assertion", errorOf(() -> approve(req, attacker)));
        // Even with alice's credential id, a signature from another key fails.
        byte[][] a = attacker.assertion(ConsentContext.hashOf(req.consentContext()), ORIGIN, RP_ID, 0x05);
        assertEquals("invalid_assertion", errorOf(() ->
                server.approve("alice", req.authReqId(), alicePasskey.credentialId, a[0], a[1], a[2])));
    }

    @Test
    void a7_aPhishingOriginIsRejected() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        byte[][] a = alicePasskey.assertion(ConsentContext.hashOf(req.consentContext()),
                "http://evil.example", RP_ID, 0x05);
        assertEquals("invalid_assertion", errorOf(() ->
                server.approve("alice", req.authReqId(), alicePasskey.credentialId, a[0], a[1], a[2])));
    }

    @Test
    void a8_approvalWithoutUserVerificationIsRejected() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        byte[][] a = alicePasskey.assertion(ConsentContext.hashOf(req.consentContext()), ORIGIN, RP_ID, 0x01);
        assertEquals("invalid_assertion", errorOf(() ->
                server.approve("alice", req.authReqId(), alicePasskey.credentialId, a[0], a[1], a[2])));
    }

    @Test
    void a9_anApprovalCannotBeReplayedAfterItIsUsed() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        String challenge = ConsentContext.hashOf(req.consentContext());
        byte[][] a = alicePasskey.assertion(challenge, ORIGIN, RP_ID, 0x05);
        server.approve("alice", req.authReqId(), alicePasskey.credentialId, a[0], a[1], a[2]);
        assertEquals("invalid_request", errorOf(() ->
                server.approve("alice", req.authReqId(), alicePasskey.credentialId, a[0], a[1], a[2])));
    }

    @Test
    void a10_aRequestCannotBeApprovedAfterItExpired() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        clock.advance(301);
        assertEquals("invalid_request", errorOf(() -> approve(req, alicePasskey)));
        assertEquals("expired_token", errorOf(() -> server.pollCiba(sam, req.authReqId())));
    }

    // ---- attacks on the actor and the request ---------------------------------------------------

    @Test
    void a11_anotherActorCannotCollectTheApprovalTokenOfARequest() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        approve(req, alicePasskey);
        Actor mallory = new Actor("mallory", "support-console");
        assertEquals("invalid_grant", errorOf(() -> server.pollCiba(mallory, req.authReqId())));
    }

    @Test
    void a12_theCibaResultCanBeCollectedOnlyOnce() {
        ProfileServer.AuthResponse req = request(sam, "alice", changeEmail);
        approve(req, alicePasskey);
        server.pollCiba(sam, req.authReqId());
        assertEquals("invalid_grant", errorOf(() -> server.pollCiba(sam, req.authReqId())));
    }

    @Test
    void a13_theTenantPolicyStopsOperationsTheActorMayNeverHave() {
        Operation delete = new Operation("/api/customers/alice", "DELETE", Map.of());
        assertEquals("access_denied", errorOf(() -> request(sam, "alice", delete)));
        Actor stranger = new Actor("stranger", "support-console");
        assertEquals("access_denied", errorOf(() -> request(stranger, "alice", changeEmail)));
    }

    @Test
    void a14_anActorCannotActForThemselves() {
        assertEquals("invalid_request", errorOf(() -> request(sam, "sam", changeEmail)));
    }

    @Test
    void a15_unknownCustomersLookTheSameAsKnownOnes() {
        ProfileServer.AuthResponse known = request(sam, "alice", changeEmail);
        ProfileServer.AuthResponse unknown = request(sam, "nobody",
                new Operation("/api/customers/nobody/email", "PATCH", Map.of("email", "x@example.org")));
        assertEquals(known.expiresIn(), unknown.expiresIn());
        assertEquals(known.interval(), unknown.interval());
        assertEquals(known.bindingMessage().length(), unknown.bindingMessage().length());
        assertEquals("authorization_pending", errorOf(() -> server.pollCiba(sam, known.authReqId())));
        assertEquals("authorization_pending", errorOf(() -> server.pollCiba(sam, unknown.authReqId())));
        clock.advance(301);
        assertEquals("expired_token", errorOf(() -> server.pollCiba(sam, known.authReqId())));
        assertEquals("expired_token", errorOf(() -> server.pollCiba(sam, unknown.authReqId())));
        // The approval device sees nothing for a customer without a passkey.
        assertTrue(server.pendingFor("nobody").isEmpty());
    }

    // ---- attacks on the tokens ------------------------------------------------------------------

    @Test
    void a16_theApprovalTokenIsNotAnAccessTokenForTheResourceServer() {
        String st = approvalToken();
        assertThrows(IllegalArgumentException.class, () -> rsValidator().validate(st));
    }

    @Test
    void a17_aDelegatedTokenIsNotAnApprovalToken() {
        String dt = server.exchange(sam, approvalToken()).accessToken();
        assertEquals("invalid_grant", errorOf(() -> server.exchange(sam, dt)));
    }

    @Test
    void a18_useLimitsAreCountedAndFailuresCanBeGivenBack() {
        DelegatedTokenValidator.Validated v = rsValidator().validate(server.exchange(sam, approvalToken()).accessToken());
        String hash = DelegatedTokenValidator.opHash(changeEmail);
        int max = v.find(hash).maxUses();
        UseCounter counter = new UseCounter(clock);
        for (int i = 0; i < max; i++) {
            assertTrue(counter.tryUse(v.jti(), hash, max, v.exp()));
        }
        assertFalse(counter.tryUse(v.jti(), hash, max, v.exp()));
        // A server failure gives one use back, so an outage does not burn the customer's approval.
        counter.release(v.jti(), hash);
        assertTrue(counter.tryUse(v.jti(), hash, max, v.exp()));
        assertFalse(counter.tryUse(v.jti(), hash, max, v.exp()));
        // Unlimited operations are never counted.
        for (int i = 0; i < 50; i++) {
            assertTrue(counter.tryUse(v.jti(), "read", Grant.UNLIMITED, v.exp()));
        }
        assertEquals(0, counter.used(v.jti(), "read"));
    }

    @Test
    void a19_aDelegatedTokenExpiresQuickly() {
        String dt = server.exchange(sam, approvalToken()).accessToken();
        clock.advance(121);
        assertThrows(IllegalArgumentException.class, () -> rsValidator().validate(dt));
    }

    @Test
    void a20_forgedAndAlgNoneTokensAreRejected() {
        String dt = server.exchange(sam, approvalToken()).accessToken();
        String[] parts = dt.split("\\.");
        // Same claims, signed by an unrelated key but claiming the real key id.
        KeyPair other = Es256.generate();
        String kid = (String) MiniJson.parseObject(new String(Base64.getUrlDecoder().decode(parts[0]),
                StandardCharsets.UTF_8)).get("kid");
        Map<String, Object> claims = MiniJson.parseObject(new String(Base64.getUrlDecoder().decode(parts[1]),
                StandardCharsets.UTF_8));
        String forged = Jwt.sign(claims, other.getPrivate(), kid, "at+jwt");
        assertThrows(IllegalArgumentException.class, () -> rsValidator().validate(forged));
        // alg none
        String none = Es256.b64("{\"alg\":\"none\",\"typ\":\"at+jwt\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + parts[1] + ".";
        assertThrows(IllegalArgumentException.class, () -> rsValidator().validate(none));
        // Tampered claims with the original signature.
        Map<String, Object> changed = new java.util.LinkedHashMap<>(claims);
        changed.put("sub", "bob");
        String tampered = parts[0] + "." + Es256.b64(CanonicalJson.write(changed).getBytes(StandardCharsets.UTF_8))
                + "." + parts[2];
        assertThrows(IllegalArgumentException.class, () -> rsValidator().validate(tampered));
    }

    @Test
    void a21_aTokenForAnotherResourceServerIsRejected() {
        String dt = server.exchange(sam, approvalToken()).accessToken();
        DelegatedTokenValidator other = new DelegatedTokenValidator(ISSUER, "another-service", server::keyById, clock);
        assertThrows(IllegalArgumentException.class, () -> other.validate(dt));
    }

    // ---- bundles: several operations, one approval ----------------------------------------------

    Operation read = new Operation("/api/customers/alice", "GET", Map.of());

    @Test
    void b1_oneApprovalCoversAllOperationsOfTheBundle() {
        ProfileServer.AuthResponse req = request(sam, "alice", read, changeEmail);
        approve(req, alicePasskey);
        String st = server.pollCiba(sam, req.authReqId()).accessToken();
        DelegatedTokenValidator.Validated v = rsValidator().validate(server.exchange(sam, st).accessToken());
        assertEquals(2, v.ops().size());
        assertNotNull(v.find(DelegatedTokenValidator.opHash(read)));
        assertNotNull(v.find(DelegatedTokenValidator.opHash(changeEmail)));
        assertEquals(1, server.decisions().size());
    }

    @Test
    void b2_theBundleIsOneConsentContext_changingAnyEntryNeedsANewApproval() {
        ProfileServer.AuthResponse a = request(sam, "alice", read, changeEmail);
        ProfileServer.AuthResponse b = request(sam, "alice", read,
                new Operation("/api/customers/alice/email", "PATCH", Map.of("email", "other@example.org")));
        assertNotEquals(ConsentContext.hashOf(a.consentContext()), ConsentContext.hashOf(b.consentContext()));
        // The passkey signature for bundle a does not approve bundle b.
        byte[][] forA = alicePasskey.assertion(ConsentContext.hashOf(a.consentContext()), ORIGIN, RP_ID, 0x05);
        assertEquals("invalid_assertion", errorOf(() ->
                server.approve("alice", b.authReqId(), alicePasskey.credentialId, forA[0], forA[1], forA[2])));
    }

    @Test
    void b3_oneForbiddenOperationRejectsTheWholeBundle() {
        Operation delete = new Operation("/api/customers/alice", "DELETE", Map.of());
        assertEquals("access_denied", errorOf(() -> request(sam, "alice", read, changeEmail, delete)));
    }

    @Test
    void b4_theTenantSetsTheUseLimitsNotTheAgent() {
        ProfileServer.AuthResponse req = request(sam, "alice", read, changeEmail);
        approve(req, alicePasskey);
        String st = server.pollCiba(sam, req.authReqId()).accessToken();
        DelegatedTokenValidator.Validated v = rsValidator().validate(server.exchange(sam, st).accessToken());
        assertEquals(Grant.UNLIMITED, v.find(DelegatedTokenValidator.opHash(read)).maxUses());
        assertEquals(3, v.find(DelegatedTokenValidator.opHash(changeEmail)).maxUses());
    }

    @Test
    void b5_emptyDuplicateAndOversizedBundlesAreRejected() {
        assertEquals("invalid_request", errorOf(() -> request(sam, "alice")));
        assertEquals("invalid_request", errorOf(() -> request(sam, "alice", read, read)));
        Operation[] many = new Operation[ProfileServer.MAX_OPERATIONS + 1];
        for (int i = 0; i < many.length; i++) {
            many[i] = new Operation("/api/customers/alice/email", "PATCH", Map.of("email", "u" + i + "@example.org"));
        }
        assertEquals("invalid_request", errorOf(() -> request(sam, "alice", many)));
    }

    // ---- each customer has their own device and identity ----------------------------------------

    TestPasskey bobPasskey;

    void enrollBob() {
        bobPasskey = new TestPasskey();
        enroll("bob", bobPasskey);
    }

    @Test
    void c1_aCustomerCannotApproveARequestForSomeoneElseEvenWithAValidPasskeyOfTheirOwn() {
        enrollBob();
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        byte[][] a = bobPasskey.assertion(ConsentContext.hashOf(req.consentContext()), ORIGIN, RP_ID, 0x05);
        // Bob is signed in on his own device and signs the right hash with his own enrolled key.
        assertEquals("invalid_request", errorOf(() ->
                server.approve("bob", req.authReqId(), bobPasskey.credentialId, a[0], a[1], a[2])));
        assertEquals("authorization_pending", errorOf(() -> server.pollCiba(sam, req.authReqId())));
    }

    @Test
    void c2_aCustomerNeverSeesAnotherCustomersRequests() {
        enrollBob();
        request(sam, "alice", read);
        ProfileServer.AuthResponse forBob = request(sam, "bob", read);
        assertEquals(1, server.pendingFor("alice").size());
        assertEquals(1, server.pendingFor("bob").size());
        assertEquals(forBob.authReqId(), server.pendingFor("bob").get(0).authReqId());
        assertEquals(0, server.sessionsFor("bob").size());
    }

    @Test
    void c3_anEnrollmentChallengeBelongsToTheCustomerItWasIssuedTo() {
        String challengeForBob = server.enrollChallenge("bob");
        TestPasskey attacker = new TestPasskey();
        assertEquals("invalid_request", errorOf(() -> server.enroll("alice", challengeForBob, attacker.credentialId,
                attacker.spki(), attacker.createClientData(challengeForBob, ORIGIN))));
        // And the attacker's key did not become one of alice's.
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        assertEquals("invalid_assertion", errorOf(() -> approve(req, attacker)));
    }

    @Test
    void c4_aCustomerCanApproveFromASecondRegisteredDevice() {
        assertEquals(1, server.credentialCount("alice"));
        assertEquals(0, server.credentialCount("bob"));
        TestPasskey laptop = new TestPasskey();
        enroll("alice", laptop);
        assertEquals(2, server.credentialCount("alice"));
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        List<String> ids = server.pendingFor("alice").get(0).credentialIds();
        assertEquals(2, ids.size());
        assertTrue(ids.contains(alicePasskey.credentialId) && ids.contains(laptop.credentialId));
        approve(req, laptop);
        assertEquals(laptop.credentialId, server.decisions().get(0).credentialId());
    }

    @Test
    void c5_theCustomerCanDeclineAndTheAgentIsTold() {
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        server.end("alice", req.authReqId());
        assertEquals("access_denied", errorOf(() -> server.pollCiba(sam, req.authReqId())));
        assertEquals("invalid_request", errorOf(() -> approve(req, alicePasskey)));
    }

    @Test
    void c6_theCustomerCanEndAnApprovedSessionBeforeTheAgentStarts() {
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        approve(req, alicePasskey);
        String st = server.pollCiba(sam, req.authReqId()).accessToken();
        server.end("alice", req.authReqId());
        assertEquals("invalid_grant", errorOf(() -> server.exchange(sam, st)));
    }

    @Test
    void c7_theCustomerCanEndARunningSession_andTheResourceServerLearnsOfIt() {
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        approve(req, alicePasskey);
        String st = server.pollCiba(sam, req.authReqId()).accessToken();
        String dt = server.exchange(sam, st).accessToken();
        DelegatedTokenValidator.Validated v = rsValidator().validate(dt);
        assertEquals(1, server.sessionsFor("alice").size());
        assertFalse(server.revokedContextHashes().contains(v.contextHash()));
        server.end("alice", req.authReqId());
        assertTrue(server.revokedContextHashes().contains(v.contextHash()));
        assertEquals(0, server.sessionsFor("alice").size());
        // The list does not grow forever: the entry goes when the token could no longer be used.
        clock.advance(121);
        assertFalse(server.revokedContextHashes().contains(v.contextHash()));
    }

    @Test
    void c8_aCustomerCannotEndSomeoneElsesRequestOrSession() {
        enrollBob();
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        assertEquals("invalid_request", errorOf(() -> server.end("bob", req.authReqId())));
        approve(req, alicePasskey);
        assertEquals("invalid_request", errorOf(() -> server.end("bob", req.authReqId())));
        assertEquals("invalid_request", errorOf(() -> server.end("bob", "no-such-request")));
    }

    @Test
    void c9_aSessionLivesOnlyAsLongAsTheTokenCould() {
        ProfileServer.AuthResponse req = request(sam, "alice", read);
        approve(req, alicePasskey);
        assertEquals(1, server.sessionsFor("alice").size());
        clock.advance(300 + 120 + 1);
        assertEquals(0, server.sessionsFor("alice").size());
    }

    @Test
    void jwksRoundTrip() {
        Map<String, Object> jwk = server.signingJwk();
        PublicKey key = Es256.fromJwk(jwk);
        assertEquals(server.keyById((String) jwk.get("kid")), key);
        assertEquals(List.of("kty", "crv", "x", "y", "alg", "use", "kid"), List.copyOf(jwk.keySet()));
    }

    @Test
    void miniJsonRejectsBadInput() {
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("{\"a\":1,\"a\":2}"));
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("{\"a\":1} x"));
        assertThrows(IllegalArgumentException.class, () -> MiniJson.parse("[1,"));
        assertEquals(Map.of("a", 1L), MiniJson.parseObject("{\"a\": 1}"));
    }
}
