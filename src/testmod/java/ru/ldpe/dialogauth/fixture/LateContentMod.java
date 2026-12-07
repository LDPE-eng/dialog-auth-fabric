package ru.ldpe.dialogauth.fixture;

import net.fabricmc.api.ModInitializer;
import net.minecraft.core.Registry;
import net.minecraft.core.registries.BuiltInRegistries;
import net.minecraft.resources.Identifier;
import net.minecraft.sounds.SoundEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class LateContentMod implements ModInitializer {
    private static final Logger LOGGER = LoggerFactory.getLogger("DialogAuthLateContentFixture");

    @Override
    public void onInitialize() {
        Identifier id = Identifier.fromNamespaceAndPath("dialogauth_fixture", "late_sound");
        Identifier declared = Identifier.fromNamespaceAndPath("dialogauth_fixture_legacy", "declared_sound");
        Registry.register(BuiltInRegistries.SOUND_EVENT, id, SoundEvent.createVariableRangeEvent(id));
        Registry.register(BuiltInRegistries.SOUND_EVENT, declared, SoundEvent.createVariableRangeEvent(declared));
        LOGGER.info("Fixture registered exact-id and metadata-declared synchronized content after Dialog Auth initialization");
    }
}
