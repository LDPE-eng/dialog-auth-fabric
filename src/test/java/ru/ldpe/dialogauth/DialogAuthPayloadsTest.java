package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import io.netty.buffer.Unpooled;
import java.util.UUID;
import net.minecraft.network.FriendlyByteBuf;
import org.junit.jupiter.api.Test;

class DialogAuthPayloadsTest {
    @Test void challengeCarriesVersionAndStableServerId() {
        UUID session = UUID.randomUUID();
        FriendlyByteBuf buffer = new FriendlyByteBuf(Unpooled.buffer());
        DialogAuthPayloads.ChallengePayload.CODEC.encode(buffer,
                new DialogAuthPayloads.ChallengePayload(session, 2, "gang"));
        DialogAuthPayloads.ChallengePayload decoded = DialogAuthPayloads.ChallengePayload.CODEC.decode(buffer);
        assertEquals(session, decoded.sessionId());
        assertEquals(2, decoded.protocolVersion());
        assertEquals(2, DialogAuthPayloads.ChallengePayload.PROTOCOL_VERSION);
        assertEquals("gang", decoded.serverId());
        assertFalse(buffer.isReadable());
    }

    @Test void encryptionConfirmationPayloadsRoundTrip() {
        UUID session = UUID.randomUUID();
        byte[] mac = new byte[] {1, 2, 3, 4};
        FriendlyByteBuf buffer = new FriendlyByteBuf(Unpooled.buffer());
        DialogAuthPayloads.ClientEnableEncryptionPayload.CODEC.encode(buffer,
                new DialogAuthPayloads.ClientEnableEncryptionPayload(session, mac));
        var clientEnable = DialogAuthPayloads.ClientEnableEncryptionPayload.CODEC.decode(buffer);
        assertEquals(session, clientEnable.sessionId());
        assertArrayEquals(mac, clientEnable.mac());
        assertFalse(buffer.isReadable());

        DialogAuthPayloads.ServerEnableEncryptionPayload.CODEC.encode(buffer,
                new DialogAuthPayloads.ServerEnableEncryptionPayload(session, mac));
        var serverEnable = DialogAuthPayloads.ServerEnableEncryptionPayload.CODEC.decode(buffer);
        assertEquals(session, serverEnable.sessionId());
        assertArrayEquals(mac, serverEnable.mac());

        DialogAuthPayloads.EncryptionReadyPayload.CODEC.encode(buffer,
                new DialogAuthPayloads.EncryptionReadyPayload(session, mac));
        var ready = DialogAuthPayloads.EncryptionReadyPayload.CODEC.decode(buffer);
        assertEquals(session, ready.sessionId());
        assertArrayEquals(mac, ready.mac());
        assertFalse(buffer.isReadable());
    }

    @Test void companionFormCarriesPolicyAndErrorButNoSecrets() {
        FriendlyByteBuf buffer = new FriendlyByteBuf(Unpooled.buffer());
        DialogAuthPayloads.AuthFormPayload.CODEC.encode(buffer,
                new DialogAuthPayloads.AuthFormPayload(2, true, "Ошибка", 8, 128));
        DialogAuthPayloads.AuthFormPayload decoded = DialogAuthPayloads.AuthFormPayload.CODEC.decode(buffer);
        assertEquals(2, decoded.protocolVersion());
        assertTrue(decoded.registering());
        assertEquals("Ошибка", decoded.error());
        assertEquals(8, decoded.minPasswordLength());
        assertEquals(128, decoded.maxPasswordLength());
        assertFalse(buffer.isReadable());
    }
}
