package ru.ldpe.dialogauth;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import net.minecraft.util.Crypt;
import net.minecraft.util.CryptException;

public final class SecureServerSession {
    private final UUID sessionId;
    private final SecretKey authKey;
    private final SecretKey transportKey;
    private final byte[] transcript;
    private final boolean transportRequired;
    private State state;
    private boolean transportEncrypted;
    private int expectedSequence;

    private SecureServerSession(UUID sessionId, AuthCrypto.SessionKeys keys, boolean transportRequired) {
        this.sessionId = sessionId;
        this.authKey = keys.authKey();
        this.transportKey = keys.transportKey();
        this.transcript = keys.transcript();
        this.transportRequired = transportRequired;
        this.state = transportRequired ? State.AWAITING_CLIENT_ENABLE : State.READY;
    }

    public static Established establish(DialogAuthIdentity identity, DialogAuthPayloads.ClientHelloPayload hello,
                                        UUID expectedSession) throws GeneralSecurityException {
        return establish(identity, hello, expectedSession, false);
    }

    public static Established establish(DialogAuthIdentity identity, DialogAuthPayloads.ClientHelloPayload hello,
                                        UUID expectedSession, boolean transportRequired) throws GeneralSecurityException {
        if (!hello.sessionId().equals(expectedSession)) throw new GeneralSecurityException("Unexpected authentication session");
        KeyPair serverKeys = AuthCrypto.generateX25519();
        byte[] serverNonce = AuthCrypto.randomBytes(32);
        byte[] clientPublic = hello.publicKey();
        byte[] serverPublic = serverKeys.getPublic().getEncoded();
        byte[] identityPublic = identity.publicKey().getEncoded();
        AuthCrypto.SessionKeys keys = AuthCrypto.deriveSessionKeys(serverKeys.getPrivate(), publicKey(clientPublic),
                hello.sessionId(), hello.nonce(), serverNonce, clientPublic, serverPublic, identityPublic);
        byte[] signature = AuthCrypto.sign(identity.privateKey(), keys.transcript());
        var packet = new DialogAuthPayloads.ServerHelloPayload(hello.sessionId(), hello.nonce(), serverNonce,
                serverPublic, identityPublic, signature);
        return new Established(packet, new SecureServerSession(hello.sessionId(), keys, transportRequired));
    }

    public byte[] acceptClientEnable(DialogAuthPayloads.ClientEnableEncryptionPayload enable) throws GeneralSecurityException {
        requireState(State.AWAITING_CLIENT_ENABLE);
        requireSession(enable.sessionId());
        byte[] expected = AuthCrypto.transportConfirmMac(transportKey, "client-enable", transcript);
        if (!AuthCrypto.verifyMac(expected, enable.mac())) {
            throw new GeneralSecurityException("Invalid client encryption confirmation");
        }
        return AuthCrypto.transportConfirmMac(transportKey, "server-enable", transcript);
    }

    public void transportActivated() throws GeneralSecurityException {
        requireState(State.AWAITING_CLIENT_ENABLE);
        state = State.AWAITING_ENCRYPTION_READY;
    }

    public void acceptEncryptionReady(DialogAuthPayloads.EncryptionReadyPayload ready) throws GeneralSecurityException {
        requireState(State.AWAITING_ENCRYPTION_READY);
        requireSession(ready.sessionId());
        byte[] expected = AuthCrypto.transportConfirmMac(transportKey, "client-ready", transcript);
        if (!AuthCrypto.verifyMac(expected, ready.mac())) {
            throw new GeneralSecurityException("Invalid encrypted transport confirmation");
        }
        transportEncrypted = true;
        state = State.READY;
    }

    public String[] decrypt(DialogAuthPayloads.ResponsePayload response) throws GeneralSecurityException {
        if (transportRequired && state != State.READY) {
            throw new GeneralSecurityException("Encrypted transport is not ready");
        }
        if (!response.sessionId().equals(sessionId) || response.sequence() != expectedSequence) {
            throw new GeneralSecurityException("Unexpected or replayed authentication response");
        }
        String[] secrets = AuthCrypto.unpackSecrets(AuthCrypto.decrypt(authKey, sessionId, expectedSequence,
                response.nonce(), response.ciphertext()));
        expectedSequence++;
        return secrets;
    }

    public Cipher transportCipher(int mode) throws CryptException {
        return Crypt.getCipher(mode, transportKey);
    }

    public boolean isTransportEncrypted() { return transportEncrypted; }
    public boolean requiresTransportEncryption() { return transportRequired; }

    private void requireSession(UUID actual) throws GeneralSecurityException {
        if (!sessionId.equals(actual)) throw new GeneralSecurityException("Unexpected authentication session");
    }

    private void requireState(State expected) throws GeneralSecurityException {
        if (state != expected) throw new GeneralSecurityException("Unexpected encryption handshake state");
    }

    private static PublicKey publicKey(byte[] encoded) throws GeneralSecurityException {
        return java.security.KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(encoded));
    }

    private enum State { AWAITING_CLIENT_ENABLE, AWAITING_ENCRYPTION_READY, READY }

    public record Established(DialogAuthPayloads.ServerHelloPayload packet, SecureServerSession session) {}
}
