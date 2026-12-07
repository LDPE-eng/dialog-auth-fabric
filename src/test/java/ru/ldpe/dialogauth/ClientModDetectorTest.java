package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;
import java.util.Set;
import net.fabricmc.loader.api.metadata.ModEnvironment;
import org.junit.jupiter.api.Test;

class ClientModDetectorTest {
    @Test void detectsCustomContentAcrossSyncedAndModdedBuiltInRegistries() {
        var result = ClientModDetector.detect(List.of(
                        mod("contentmod"), mod("library"), mod("empty-mod")),
                List.of(registry("item", "minecraft", "contentmod"),
                        registry("block", "contentmod"),
                        registry("entity_type", "contentmod"),
                        registry("sound_event", "contentmod")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "contentmod"), result.requiredMods());
        assertEquals(Set.of("contentmod"), result.detectedMods());
        assertTrue(result.unknownNamespaces().isEmpty());
    }

    @Test void requiresBothSyncedAndModdedAndTreatsBrigadierAsVanilla() {
        var result = ClientModDetector.detect(List.of(mod("contentmod"), mod("othermod")),
                List.of(new ClientModDetector.RegistryInfo("item", true, false, Set.of("contentmod")),
                        new ClientModDetector.RegistryInfo("block", false, true, Set.of("othermod")),
                        registry("command_argument_type", "brigadier")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion"), result.requiredMods());
        assertTrue(result.detectedMods().isEmpty());
        assertTrue(result.unknownNamespaces().isEmpty());
    }

    @Test void skipsAutoServerOnlyModsAndDialogAuthWithoutUnknownWarnings() {
        var result = ClientModDetector.detect(List.of(
                        mod("serverutils", ModEnvironment.SERVER), mod("dialogauth"), mod("contentmod")),
                List.of(registry("item", "serverutils", "dialogauth", "contentmod")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "contentmod"), result.requiredMods());
        assertEquals(Set.of("contentmod"), result.detectedMods());
        assertTrue(result.unknownNamespaces().isEmpty());
    }

    @Test void rejectsManualForcedAndOptionalServerOnlyModsAcrossAncestorChain() {
        var nested = new ClientModDetector.ModInfo("nested", ModEnvironment.UNIVERSAL, List.of(), "parent", List.of());
        var parent = mod("parent", ModEnvironment.SERVER);
        for (var selection : List.of(
                selection(false, List.of("manualserver"), List.of(), List.of(), Map.of()),
                selection(false, List.of(), List.of(), List.of("manualserver"), Map.of()),
                selection(false, List.of(), List.of("manualserver"), List.of(), List.of(), Map.of()))) {
            var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(
                    List.of(mod("manualserver", ModEnvironment.SERVER)), List.of(), selection));
            assertTrue(error.getMessage().contains("environment=server"));
        }
        var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(
                List.of(nested, parent), List.of(),
                selection(false, List.of(), List.of(), List.of("nested"), Map.of())));
        assertTrue(error.getMessage().contains("nested -> parent"));
        assertTrue(error.getMessage().contains("environment=server at parent"));
    }

    @Test void reportsUnknownAndAmbiguousNamespacesWithoutGuessing() {
        var result = ClientModDetector.detect(List.of(
                        declaringMod("first", "sharedns"), declaringMod("second", "sharedns"),
                        mod("mystery-content")),
                List.of(registry("item", "mystery", "sharedns")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion"), result.requiredMods());
        assertTrue(result.detectedMods().isEmpty());
        assertEquals(Set.of("mystery", "sharedns"), result.unknownNamespaces().stream()
                .map(ClientModDetector.UnknownNamespace::namespace).collect(java.util.stream.Collectors.toSet()));
    }

    @Test void resolvesExplicitMetadataAndConfigOverrides() {
        var result = ClientModDetector.detect(List.of(
                        declaringMod("actualmod", "legacyns"), mod("othermod")),
                List.of(registry("item", "legacyns", "otherns")),
                selection(true, List.of(), List.of(), List.of(), Map.of("otherns", "othermod")));

        assertEquals(Set.of("dialogauth-companion", "actualmod", "othermod"), result.requiredMods());
        assertEquals(Set.of("actualmod", "othermod"), result.detectedMods());
        assertTrue(result.unknownNamespaces().isEmpty());
    }

    @Test void rejectsMissingAndAmbiguousConfiguredOverrideTargets() {
        var missing = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(
                List.of(mod("actualmod")), List.of(),
                selection(true, List.of(), List.of(), List.of(), Map.of("legacyns", "missingmod"))));
        assertTrue(missing.getMessage().contains("legacyns=missingmod"));
        assertTrue(missing.getMessage().contains("not installed"));

        var ambiguous = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(
                List.of(mod("duplicated"), mod("duplicated")), List.of(),
                selection(true, List.of(), List.of(), List.of(), Map.of("legacyns", "duplicated"))));
        assertTrue(ambiguous.getMessage().contains("Ambiguous installed mod id duplicated"));
    }

    @Test void exactModIdWinsOverAnotherModsMetadataDeclaration() {
        var result = ClientModDetector.detect(List.of(
                        mod("exactns"), declaringMod("othermod", "exactns")),
                List.of(registry("item", "exactns")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "exactns"), result.requiredMods());
        assertEquals(Set.of("exactns"), result.detectedMods());
    }

    @Test void forceAndExplicitRequiredBeatExcludeButAreNotReportedAsAutoDetected() {
        var result = ClientModDetector.detect(List.of(
                        mod("explicit"), mod("forced"), mod("excluded"), mod("ordinary")),
                List.of(registry("item", "explicit", "forced", "excluded", "ordinary")),
                selection(true, List.of("explicit"), List.of("explicit", "forced", "excluded"),
                        List.of("forced"), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "explicit", "forced", "ordinary"), result.requiredMods());
        assertEquals(Set.of("ordinary"), result.detectedMods());
    }

    @Test void recursivelyAddsDependsAndTraversesEveryContainedModuleInTopLevelJar() {
        var fabricBase = new ClientModDetector.ModInfo("fabric-api-base", ModEnvironment.UNIVERSAL,
                List.of("fabricloader"), "fabric-api", List.of());
        var fabricItem = new ClientModDetector.ModInfo("fabric-item-api-v1", ModEnvironment.UNIVERSAL,
                List.of("fabric-api-base", "minecraft"), "fabric-api", List.of());
        var unselectedModule = new ClientModDetector.ModInfo("fabric-extra", ModEnvironment.UNIVERSAL,
                List.of("extra-library"), "fabric-api", List.of());
        var result = ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("contentmod", ModEnvironment.UNIVERSAL, List.of("library")),
                        new ClientModDetector.ModInfo("library", ModEnvironment.UNIVERSAL, List.of("fabric-item-api-v1")),
                        mod("fabric-api"), mod("extra-library"), fabricBase, fabricItem, unselectedModule),
                List.of(registry("item", "contentmod")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "contentmod", "library", "fabric-api", "extra-library"),
                result.requiredMods());
        assertFalse(result.requiredMods().contains("fabric-item-api-v1"));
        assertFalse(result.requiredMods().contains("fabric-extra"));
        assertFalse(result.requiredMods().contains("minecraft"));
        assertFalse(result.requiredMods().contains("fabricloader"));
    }

    @Test void missingMandatoryDependencyFailsWithFullDependencyPath() {
        var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("contentmod", ModEnvironment.UNIVERSAL, List.of("library")),
                        new ClientModDetector.ModInfo("library", ModEnvironment.UNIVERSAL, List.of("missinglib"))),
                List.of(registry("item", "contentmod")),
                selection(true, List.of(), List.of(), List.of(), Map.of())));

        assertTrue(error.getMessage().contains("Mandatory dependency is not installed: contentmod -> library -> missinglib"));
    }

    @Test void serverOnlyMandatoryDependencyFailsWithFullPathEvenWhenForced() {
        var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("contentmod", ModEnvironment.UNIVERSAL, List.of("serverlib")),
                        mod("serverlib", ModEnvironment.SERVER)),
                List.of(), selection(false, List.of(), List.of(), List.of("contentmod"), Map.of())));

        assertTrue(error.getMessage().contains("contentmod -> serverlib"));
        assertTrue(error.getMessage().contains("environment=server"));
    }

    @Test void excludedMandatoryDependencyFailsWithFullPathEvenWhenDependencyIsForced() {
        var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("contentmod", ModEnvironment.UNIVERSAL, List.of("library")),
                        mod("library")),
                List.of(), selection(false, List.of("contentmod"), List.of("library"), List.of("library"), Map.of())));

        assertTrue(error.getMessage().contains("Mandatory dependency is excluded by client-auto-exclude-mods: contentmod -> library"));
    }

    @Test void unselectedContainedModuleAlsoFailsFastForMissingMandatoryDependency() {
        var selected = new ClientModDetector.ModInfo("selected-module", ModEnvironment.UNIVERSAL,
                List.of(), "bundle", List.of());
        var unselected = new ClientModDetector.ModInfo("unselected-module", ModEnvironment.UNIVERSAL,
                List.of("missinglib"), "bundle", List.of());
        var error = assertThrows(ClientModDetector.DetectionException.class, () -> ClientModDetector.detect(
                List.of(mod("bundle"), selected, unselected), List.of(),
                selection(false, List.of("selected-module"), List.of(), List.of(), Map.of())));

        assertTrue(error.getMessage().contains("bundle -> unselected-module -> missinglib"));
    }

    @Test void explicitOptionalIsNotPromotedByAutoAndItsDependenciesRemainOptional() {
        var result = ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("voicechat", ModEnvironment.UNIVERSAL, List.of("voice-library")),
                        mod("voice-library")),
                List.of(registry("sound_event", "voicechat")),
                selection(true, List.of(), List.of("voicechat"), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion"), result.requiredMods());
        assertEquals(Set.of("voicechat", "voice-library"), result.optionalMods());
        assertTrue(result.detectedMods().isEmpty());
    }

    @Test void autoDetectCanBeDisabledWithoutLosingManualDependenciesOrCompanion() {
        var result = ClientModDetector.detect(List.of(
                        new ClientModDetector.ModInfo("manual", ModEnvironment.UNIVERSAL, List.of("library")),
                        mod("library"), mod("automatic")),
                List.of(registry("item", "automatic")),
                selection(false, List.of("manual"), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion", "manual", "library"), result.requiredMods());
        assertTrue(result.detectedMods().isEmpty());
    }

    @Test void doesNotFlagVanillaOnlyRegistriesOrUnrelatedInstalledMods() {
        var result = ClientModDetector.detect(List.of(mod("performance"), mod("visuals")),
                List.of(registry("item", "minecraft"), registry("sound_event", "minecraft")),
                selection(true, List.of(), List.of(), List.of(), Map.of()));

        assertEquals(Set.of("dialogauth-companion"), result.requiredMods());
        assertTrue(result.detectedMods().isEmpty());
        assertTrue(result.unknownNamespaces().isEmpty());
    }

    @Test void explicitExampleKitIsRetainedWithoutProductionClaimsOrCultistGuessing() {
        var result = ClientModDetector.detect(List.of(
                        mod("fabric-api"), mod("trmt"), mod("friendlyenderman"), mod("modernfix")),
                List.of(registry("item", "trmt"), registry("entity_type", "friendlyenderman")),
                selection(true, List.of("fabric-api", "trmt", "friendlyenderman", "modernfix", "dialogauth-companion"),
                        List.of(), List.of(), Map.of()));

        assertEquals(Set.of("fabric-api", "trmt", "friendlyenderman", "modernfix", "dialogauth-companion"),
                result.requiredMods());
        assertTrue(result.detectedMods().isEmpty());
        assertFalse(result.requiredMods().contains("cultist"));
    }

    private static ClientModDetector.ModInfo mod(String id) {
        return mod(id, ModEnvironment.UNIVERSAL);
    }

    private static ClientModDetector.ModInfo mod(String id, ModEnvironment environment) {
        return new ClientModDetector.ModInfo(id, environment, List.of());
    }

    private static ClientModDetector.ModInfo declaringMod(String id, String namespace) {
        return new ClientModDetector.ModInfo(id, ModEnvironment.UNIVERSAL, List.of(), null, List.of(namespace));
    }

    private static ClientModDetector.RegistryInfo registry(String id, String... namespaces) {
        return new ClientModDetector.RegistryInfo(id, Set.of(namespaces));
    }

    private static ClientModDetector.Selection selection(boolean autoDetect, List<String> required,
                                                         List<String> excluded, List<String> forced,
                                                         Map<String, String> overrides) {
        return new ClientModDetector.Selection(autoDetect, required, List.of(), excluded, forced, overrides);
    }

    private static ClientModDetector.Selection selection(boolean autoDetect, List<String> required,
                                                         List<String> optional, List<String> excluded,
                                                         List<String> forced, Map<String, String> overrides) {
        return new ClientModDetector.Selection(autoDetect, required, optional, excluded, forced, overrides);
    }
}
