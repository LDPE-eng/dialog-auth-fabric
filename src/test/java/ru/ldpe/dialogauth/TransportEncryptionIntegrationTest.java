package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.crypto.Cipher;
import net.minecraft.network.CipherDecoder;
import net.minecraft.network.CipherEncoder;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.Varint21FrameDecoder;
import net.minecraft.network.Varint21LengthFieldPrepender;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.PacketFlow;
import net.minecraft.util.Crypt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TransportEncryptionIntegrationTest {
    private static final byte[] SECRET = "TOP_SECRET_CHAT_MESSAGE_42".getBytes(StandardCharsets.UTF_8);

    @TempDir Path directory;

    @Test void fullHandshakeHidesAndRestoresSecretInBothDirections() throws Exception {
        try (Harness harness = new Harness(new DialogAuthIdentity(directory))) {
            harness.completeHandshake();

            byte[] clientWire = harness.sendSecret(harness.client, harness.server);
            byte[] serverWire = harness.sendSecret(harness.server, harness.client);

            assertFalse(contains(clientWire, SECRET));
            assertFalse(contains(serverWire, SECRET));
            assertTrue(harness.clientConnection.isEncrypted());
            assertTrue(harness.serverConnection.isEncrypted());
            assertTrue(harness.serverSession.isTransportEncrypted());
            assertNotNull(harness.client.pipeline().get(CipherDecoder.class));
            assertNotNull(harness.client.pipeline().get(CipherEncoder.class));
            assertNotNull(harness.server.pipeline().get(CipherDecoder.class));
            assertNotNull(harness.server.pipeline().get(CipherEncoder.class));
        }
    }

    @Test void sequentialAndConcurrentSessionsHaveIndependentWorkingTransports() throws Exception {
        DialogAuthIdentity identity = new DialogAuthIdentity(directory);
        for (int i = 0; i < 3; i++) runSession(identity);

        ExecutorService executor = Executors.newFixedThreadPool(4);
        try {
            List<Callable<Void>> sessions = new ArrayList<>();
            for (int i = 0; i < 8; i++) sessions.add(() -> {
                runSession(identity);
                return null;
            });
            for (Future<Void> result : executor.invokeAll(sessions)) result.get();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test void tamperedConfirmationsAndPrematureResponsesAreRejected() throws Exception {
        DialogAuthIdentity identity = new DialogAuthIdentity(directory);
        try (Harness harness = new Harness(identity)) {
            harness.start();
            var enable = harness.clientEnable();
            enable.mac()[0] ^= 1;
            assertThrows(GeneralSecurityException.class, () -> harness.serverSession.acceptClientEnable(enable));
            assertFalse(harness.serverConnection.isEncrypted());
        }

        try (Harness harness = new Harness(identity)) {
            harness.start();
            var serverEnable = harness.acceptClientEnable();
            byte[] expected = AuthCrypto.transportConfirmMac(harness.clientKeys.transportKey(), "server-enable",
                    harness.clientKeys.transcript());
            serverEnable.mac()[0] ^= 1;
            assertFalse(AuthCrypto.verifyMac(expected, serverEnable.mac()));
            assertFalse(harness.clientConnection.isEncrypted());
        }

        try (Harness harness = new Harness(identity)) {
            harness.start();
            var serverEnable = harness.acceptClientEnable();
            var ready = harness.activateClient(serverEnable);
            ready.mac()[0] ^= 1;
            assertThrows(GeneralSecurityException.class, () -> harness.serverSession.acceptEncryptionReady(ready));
            assertFalse(harness.serverSession.isTransportEncrypted());
        }

        try (Harness harness = new Harness(identity)) {
            harness.start();
            var serverEnable = harness.acceptClientEnable();
            harness.activateClient(serverEnable);
            var encrypted = AuthCrypto.encrypt(harness.clientKeys.authKey(), harness.sessionId, 0,
                    AuthCrypto.packSecrets("password", "password"));
            var premature = new DialogAuthPayloads.ResponsePayload(harness.sessionId, 0, encrypted.nonce(),
                    encrypted.ciphertext());
            assertThrows(GeneralSecurityException.class, () -> harness.serverSession.decrypt(premature));
        }
    }

    private static void runSession(DialogAuthIdentity identity) throws Exception {
        try (Harness harness = new Harness(identity)) {
            harness.completeHandshake();
            assertFalse(contains(harness.sendSecret(harness.client, harness.server), SECRET));
            assertFalse(contains(harness.sendSecret(harness.server, harness.client), SECRET));
        }
    }

    private static boolean contains(byte[] content, byte[] sought) {
        outer: for (int i = 0; i <= content.length - sought.length; i++) {
            for (int j = 0; j < sought.length; j++) {
                if (content[i + j] != sought[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static final class Harness implements AutoCloseable {
        final UUID sessionId = UUID.randomUUID();
        final Connection clientConnection;
        final Connection serverConnection;
        final EmbeddedChannel client;
        final EmbeddedChannel server;
        final DialogAuthIdentity identity;
        KeyPair clientAgreement;
        byte[] clientNonce;
        SecureServerSession serverSession;
        AuthCrypto.SessionKeys clientKeys;

        Harness(DialogAuthIdentity identity) throws Exception {
            this.identity = identity;
            client = channel();
            server = channel();
            clientConnection = connection(PacketFlow.CLIENTBOUND, client);
            serverConnection = connection(PacketFlow.SERVERBOUND, server);
        }

        void completeHandshake() throws Exception {
            start();
            var serverEnable = acceptClientEnable();
            var ready = activateClient(serverEnable);
            var decoded = exchange(client, server, DialogAuthPayloads.EncryptionReadyPayload.CODEC, ready);
            serverSession.acceptEncryptionReady(decoded);
        }

        void start() throws Exception {
            var challenge = new DialogAuthPayloads.ChallengePayload(sessionId,
                    DialogAuthPayloads.ChallengePayload.PROTOCOL_VERSION, "integration");
            var decodedChallenge = exchange(server, client, DialogAuthPayloads.ChallengePayload.CODEC, challenge);
            assertEquals(2, decodedChallenge.protocolVersion());

            clientAgreement = AuthCrypto.generateX25519();
            clientNonce = AuthCrypto.randomBytes(32);
            var hello = new DialogAuthPayloads.ClientHelloPayload(sessionId, clientNonce,
                    clientAgreement.getPublic().getEncoded());
            var decodedHello = exchange(client, server, DialogAuthPayloads.ClientHelloPayload.CODEC, hello);
            var established = SecureServerSession.establish(identity, decodedHello, sessionId, true);
            serverSession = established.session();
            var serverHello = exchange(server, client, DialogAuthPayloads.ServerHelloPayload.CODEC, established.packet());
            clientKeys = AuthCrypto.deriveSessionKeys(clientAgreement.getPrivate(),
                    KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(serverHello.publicKey())),
                    sessionId, clientNonce, serverHello.serverNonce(), clientAgreement.getPublic().getEncoded(),
                    serverHello.publicKey(), serverHello.identityPublicKey());
            assertTrue(AuthCrypto.verify(identity.publicKey(), clientKeys.transcript(), serverHello.signature()));
        }

        DialogAuthPayloads.ClientEnableEncryptionPayload clientEnable() throws Exception {
            return new DialogAuthPayloads.ClientEnableEncryptionPayload(sessionId,
                    AuthCrypto.transportConfirmMac(clientKeys.transportKey(), "client-enable", clientKeys.transcript()));
        }

        DialogAuthPayloads.ServerEnableEncryptionPayload acceptClientEnable() throws Exception {
            var enable = exchange(client, server, DialogAuthPayloads.ClientEnableEncryptionPayload.CODEC, clientEnable());
            byte[] serverMac = serverSession.acceptClientEnable(enable);
            var serverEnable = new DialogAuthPayloads.ServerEnableEncryptionPayload(sessionId, serverMac);
            write(server, DialogAuthPayloads.ServerEnableEncryptionPayload.CODEC, serverEnable);
            serverConnection.setEncryptionKey(serverSession.transportCipher(Cipher.DECRYPT_MODE),
                    serverSession.transportCipher(Cipher.ENCRYPT_MODE));
            serverSession.transportActivated();
            return serverEnable;
        }

        DialogAuthPayloads.EncryptionReadyPayload activateClient(
                DialogAuthPayloads.ServerEnableEncryptionPayload expected) throws Exception {
            deliver(server, client);
            var serverEnable = read(client, DialogAuthPayloads.ServerEnableEncryptionPayload.CODEC);
            assertEquals(expected.sessionId(), serverEnable.sessionId());
            byte[] expectedMac = AuthCrypto.transportConfirmMac(clientKeys.transportKey(), "server-enable",
                    clientKeys.transcript());
            assertTrue(AuthCrypto.verifyMac(expectedMac, serverEnable.mac()));
            clientConnection.setEncryptionKey(Crypt.getCipher(Cipher.DECRYPT_MODE, clientKeys.transportKey()),
                    Crypt.getCipher(Cipher.ENCRYPT_MODE, clientKeys.transportKey()));
            return new DialogAuthPayloads.EncryptionReadyPayload(sessionId,
                    AuthCrypto.transportConfirmMac(clientKeys.transportKey(), "client-ready", clientKeys.transcript()));
        }

        byte[] sendSecret(EmbeddedChannel sender, EmbeddedChannel receiver) {
            assertTrue(sender.writeOutbound(Unpooled.copiedBuffer(SECRET)));
            byte[] wire = deliver(sender, receiver);
            assertFalse(contains(wire, SECRET));
            ByteBuf decoded = receiver.readInbound();
            assertNotNull(decoded);
            try {
                byte[] plaintext = new byte[decoded.readableBytes()];
                decoded.readBytes(plaintext);
                assertArrayEquals(SECRET, plaintext);
            } finally {
                decoded.release();
            }
            assertNull(receiver.readInbound());
            return wire;
        }

        private static EmbeddedChannel channel() {
            EmbeddedChannel channel = new EmbeddedChannel();
            channel.pipeline().addLast("splitter", new Varint21FrameDecoder(null));
            channel.pipeline().addLast("prepender", new Varint21LengthFieldPrepender());
            return channel;
        }

        private static Connection connection(PacketFlow flow, EmbeddedChannel channel) throws Exception {
            Connection connection = new Connection(flow);
            Field field = Connection.class.getDeclaredField("channel");
            field.setAccessible(true);
            field.set(connection, channel);
            return connection;
        }

        private static <T> T exchange(EmbeddedChannel sender, EmbeddedChannel receiver,
                                      StreamCodec<FriendlyByteBuf, T> codec, T payload) {
            write(sender, codec, payload);
            deliver(sender, receiver);
            return read(receiver, codec);
        }

        private static <T> void write(EmbeddedChannel sender, StreamCodec<FriendlyByteBuf, T> codec, T payload) {
            FriendlyByteBuf buffer = new FriendlyByteBuf(Unpooled.buffer());
            codec.encode(buffer, payload);
            assertTrue(sender.writeOutbound(buffer));
        }

        private static byte[] deliver(EmbeddedChannel sender, EmbeddedChannel receiver) {
            ByteArrayOutputStream captured = new ByteArrayOutputStream();
            ByteBuf wire;
            while ((wire = sender.readOutbound()) != null) {
                byte[] bytes = new byte[wire.readableBytes()];
                wire.getBytes(wire.readerIndex(), bytes);
                captured.writeBytes(bytes);
                receiver.writeInbound(wire);
            }
            return captured.toByteArray();
        }

        private static <T> T read(EmbeddedChannel receiver, StreamCodec<FriendlyByteBuf, T> codec) {
            ByteBuf frame = receiver.readInbound();
            assertNotNull(frame);
            try {
                FriendlyByteBuf buffer = new FriendlyByteBuf(frame);
                T decoded = codec.decode(buffer);
                assertFalse(buffer.isReadable());
                return decoded;
            } finally {
                frame.release();
            }
        }

        @Override public void close() {
            client.finishAndReleaseAll();
            server.finishAndReleaseAll();
        }
    }
}
