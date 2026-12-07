package ru.ldpe.dialogauth;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.fabricmc.fabric.api.event.registry.RegistryAttribute;
import net.fabricmc.fabric.api.event.registry.RegistryAttributeHolder;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.CustomValue;
import net.fabricmc.loader.api.metadata.ModDependency;
import net.fabricmc.loader.api.metadata.ModEnvironment;
import net.fabricmc.loader.api.metadata.ModMetadata;
import net.minecraft.core.Registry;
import net.minecraft.core.registries.BuiltInRegistries;
import net.minecraft.resources.Identifier;

public final class ClientModDetector {
    public static final String REGISTRY_NAMESPACES_CUSTOM_KEY = "dialogauth:registry-namespaces";
    private static final String COMPANION_ID = "dialogauth-companion";
    private static final String SERVER_MOD_ID = "dialogauth";
    private static final Set<String> RUNTIME_MOD_IDS = Set.of("minecraft", "java", "fabricloader");
    private static final Set<String> VANILLA_NAMESPACES = Set.of(Identifier.DEFAULT_NAMESPACE, "brigadier");

    public record ModInfo(String id, ModEnvironment environment, List<String> depends,
                          String containingModId, List<String> registryNamespaces) {
        public ModInfo {
            depends = List.copyOf(depends);
            registryNamespaces = List.copyOf(registryNamespaces);
        }

        public ModInfo(String id, ModEnvironment environment, List<String> depends) {
            this(id, environment, depends, null, List.of());
        }
    }

    public record RegistryInfo(String id, boolean synced, boolean modded, Set<String> namespaces) {
        public RegistryInfo {
            namespaces = Set.copyOf(namespaces);
        }

        public RegistryInfo(String id, Set<String> namespaces) {
            this(id, true, true, namespaces);
        }
    }

    public record Selection(boolean autoDetect, List<String> requiredMods, List<String> optionalMods,
                            List<String> excludedMods, List<String> forceRequiredMods,
                            Map<String, String> namespaceOverrides) {
        public Selection {
            requiredMods = List.copyOf(requiredMods);
            optionalMods = List.copyOf(optionalMods);
            excludedMods = List.copyOf(excludedMods);
            forceRequiredMods = List.copyOf(forceRequiredMods);
            namespaceOverrides = Map.copyOf(namespaceOverrides);
        }
    }

    public record UnknownNamespace(String registry, String namespace, String reason) {}
    public record Result(Set<String> requiredMods, Set<String> optionalMods, Set<String> detectedMods,
                         Set<UnknownNamespace> unknownNamespaces) {
        public Result {
            requiredMods = Collections.unmodifiableSet(new LinkedHashSet<>(requiredMods));
            optionalMods = Collections.unmodifiableSet(new LinkedHashSet<>(optionalMods));
            detectedMods = Collections.unmodifiableSet(new LinkedHashSet<>(detectedMods));
            unknownNamespaces = Set.copyOf(unknownNamespaces);
        }
    }

    public static final class DetectionException extends RuntimeException {
        public DetectionException(String message) {
            super(message);
        }
    }

    private record Work(String topLevelId, boolean required, List<String> path) {
        private Work {
            path = List.copyOf(path);
        }
    }

    private ClientModDetector() {}

    public static Result detectFromFabric(DialogAuthConfig config) {
        FabricLoader loader = FabricLoader.getInstance();
        List<ModInfo> mods = new ArrayList<>();
        for (ModContainer container : loader.getAllMods()) {
            ModMetadata metadata = container.getMetadata();
            List<String> depends = metadata.getDepends().stream()
                    .filter(dependency -> dependency.getKind() == ModDependency.Kind.DEPENDS)
                    .map(ModDependency::getModId).toList();
            String containingMod = container.getContainingMod()
                    .map(parent -> parent.getMetadata().getId()).orElse(null);
            mods.add(new ModInfo(metadata.getId(), metadata.getEnvironment(), depends, containingMod,
                    declaredRegistryNamespaces(metadata)));
        }
        List<RegistryInfo> registries = new ArrayList<>();
        for (Registry<?> registry : BuiltInRegistries.REGISTRY) {
            RegistryAttributeHolder attributes = RegistryAttributeHolder.get(registry);
            boolean synced = attributes.hasAttribute(RegistryAttribute.SYNCED);
            boolean modded = attributes.hasAttribute(RegistryAttribute.MODDED);
            Set<String> namespaces = new LinkedHashSet<>();
            registry.keySet().forEach(id -> namespaces.add(id.getNamespace()));
            registries.add(new RegistryInfo(registry.key().identifier().toString(), synced, modded, namespaces));
        }
        return detect(mods, registries, new Selection(config.clientAutoDetect(), config.clientRequiredMods(),
                config.clientOptionalMods(), config.clientAutoExcludeMods(), config.clientForceRequiredMods(),
                config.clientRegistryNamespaceOverrides()));
    }

    public static Result detect(Collection<ModInfo> modInfos, Collection<RegistryInfo> registries, Selection selection) {
        Map<String, ModInfo> mods = indexMods(modInfos);
        validateOverrides(mods, selection.namespaceOverrides());
        Map<String, String> metadataNamespaces = metadataNamespaces(mods);
        Map<String, List<String>> jarModules = jarModules(mods);
        Set<String> excluded = new LinkedHashSet<>(selection.excludedMods());
        Set<String> explicitlyRequired = new LinkedHashSet<>();
        LinkedHashSet<String> required = new LinkedHashSet<>();
        LinkedHashSet<String> optional = new LinkedHashSet<>();

        addRoot(COMPANION_ID, true, true, mods, required, optional);
        for (String id : selection.requiredMods()) {
            explicitlyRequired.add(topLevelId(id, mods));
            addRoot(id, true, false, mods, required, optional);
        }
        for (String id : selection.forceRequiredMods()) {
            explicitlyRequired.add(topLevelId(id, mods));
            addRoot(id, true, false, mods, required, optional);
        }
        for (String id : selection.optionalMods()) addRoot(id, false, true, mods, required, optional);

        LinkedHashSet<String> detected = new LinkedHashSet<>();
        Set<UnknownNamespace> unknown = new LinkedHashSet<>();
        if (selection.autoDetect()) {
            for (RegistryInfo registry : registries) {
                if (!registry.synced() || !registry.modded()) continue;
                List<String> namespaces = new ArrayList<>(registry.namespaces());
                Collections.sort(namespaces);
                for (String namespace : namespaces) {
                    if (VANILLA_NAMESPACES.contains(namespace)) continue;
                    String modId = resolveNamespace(namespace, mods, metadataNamespaces, selection.namespaceOverrides());
                    if (modId == null) {
                        unknown.add(new UnknownNamespace(registry.id(), namespace,
                                "no exact mod id, unambiguous metadata declaration, or configured override"));
                        continue;
                    }
                    String topLevel = topLevelId(modId, mods);
                    if (serverOnlyAncestor(modId, mods) != null || topLevel.equals(SERVER_MOD_ID)) continue;
                    if (isExcluded(modId, topLevel, excluded, explicitlyRequired)) continue;
                    if (optional.contains(topLevel) || required.contains(topLevel)) continue;
                    setStatus(topLevel, true, required, optional);
                    detected.add(topLevel);
                }
            }
        }

        Deque<Work> pending = new ArrayDeque<>();
        required.forEach(id -> pending.addLast(new Work(id, true, List.of(id))));
        optional.forEach(id -> pending.addLast(new Work(id, false, List.of(id))));
        Set<Work> expanded = new LinkedHashSet<>();
        while (!pending.isEmpty()) {
            Work work = pending.removeFirst();
            if (!expanded.add(work)) continue;
            for (String moduleId : jarModules.getOrDefault(work.topLevelId(), List.of())) {
                ModInfo module = mods.get(moduleId);
                for (String dependencyId : module.depends()) {
                    if (RUNTIME_MOD_IDS.contains(dependencyId)) continue;
                    List<String> path = dependencyPath(work.path(), moduleId, dependencyId);
                    ModInfo dependency = mods.get(dependencyId);
                    if (dependency == null) failDependency(path, "is not installed");
                    String topLevel = topLevelId(dependencyId, mods);
                    String serverAncestor = serverOnlyAncestor(dependencyId, mods);
                    if (serverAncestor != null) failDependency(path, "has environment=server at " + serverAncestor);
                    if (topLevel.equals(SERVER_MOD_ID)) failDependency(path, "is the Dialog Auth server mod");
                    if (excluded.contains(dependencyId) || excluded.contains(topLevel)) {
                        failDependency(path, "is excluded by client-auto-exclude-mods");
                    }
                    if (setStatus(topLevel, work.required(), required, optional)) {
                        pending.addLast(new Work(topLevel, work.required(), path));
                    }
                }
            }
        }
        return new Result(required, optional, detected, unknown);
    }

    private static Map<String, ModInfo> indexMods(Collection<ModInfo> modInfos) {
        Map<String, List<ModInfo>> grouped = new LinkedHashMap<>();
        modInfos.forEach(mod -> grouped.computeIfAbsent(mod.id(), ignored -> new ArrayList<>()).add(mod));
        for (Map.Entry<String, List<ModInfo>> entry : grouped.entrySet()) {
            if (entry.getValue().size() > 1) {
                throw new DetectionException("Ambiguous installed mod id " + entry.getKey() + ": multiple containers");
            }
        }
        Map<String, ModInfo> mods = new LinkedHashMap<>();
        grouped.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .forEach(entry -> mods.put(entry.getKey(), entry.getValue().getFirst()));
        return mods;
    }

    private static void validateOverrides(Map<String, ModInfo> mods, Map<String, String> overrides) {
        for (Map.Entry<String, String> entry : overrides.entrySet()) {
            if (!mods.containsKey(entry.getValue())) {
                throw new DetectionException("Invalid client-registry-namespace-overrides entry " + entry.getKey()
                        + "=" + entry.getValue() + ": target mod is not installed");
            }
        }
    }

    private static void addRoot(String id, boolean required, boolean allowMissing, Map<String, ModInfo> mods,
                                Set<String> requiredMods, Set<String> optionalMods) {
        String topLevel = topLevelId(id, mods);
        ModInfo mod = mods.get(id);
        if (mod == null) {
            if (!allowMissing && !topLevel.equals(COMPANION_ID)) {
                throw new DetectionException("Required client mod is not installed: " + id);
            }
            setStatus(topLevel, required, requiredMods, optionalMods);
            return;
        }
        String serverAncestor = serverOnlyAncestor(id, mods);
        if (serverAncestor != null) {
            throw new DetectionException("Client mod " + id + " is not distributable: environment=server at "
                    + serverAncestor + " (ancestor chain " + String.join(" -> ", ancestorChain(id, mods)) + ")");
        }
        if (topLevel.equals(SERVER_MOD_ID)) throw new DetectionException("Dialog Auth server mod is not distributable: " + id);
        setStatus(topLevel, required, requiredMods, optionalMods);
    }

    private static boolean setStatus(String id, boolean required, Set<String> requiredMods, Set<String> optionalMods) {
        if (required) {
            boolean changed = requiredMods.add(id);
            changed |= optionalMods.remove(id);
            return changed;
        }
        return !requiredMods.contains(id) && optionalMods.add(id);
    }

    private static Map<String, List<String>> jarModules(Map<String, ModInfo> mods) {
        Map<String, List<String>> modules = new LinkedHashMap<>();
        for (String id : mods.keySet()) modules.computeIfAbsent(topLevelId(id, mods), ignored -> new ArrayList<>()).add(id);
        modules.values().forEach(Collections::sort);
        return modules;
    }

    private static List<String> dependencyPath(List<String> rootPath, String module, String dependency) {
        List<String> path = new ArrayList<>(rootPath);
        if (!module.equals(path.getLast())) path.add(module);
        path.add(dependency);
        return path;
    }

    private static void failDependency(List<String> path, String reason) {
        throw new DetectionException("Mandatory dependency " + reason + ": " + String.join(" -> ", path));
    }

    private static boolean isExcluded(String id, String topLevel, Set<String> excluded, Set<String> explicitlyRequired) {
        return (excluded.contains(id) || excluded.contains(topLevel))
                && !explicitlyRequired.contains(id) && !explicitlyRequired.contains(topLevel);
    }

    private static String serverOnlyAncestor(String id, Map<String, ModInfo> mods) {
        for (String ancestor : ancestorChain(id, mods)) {
            ModInfo mod = mods.get(ancestor);
            if (mod != null && mod.environment() == ModEnvironment.SERVER) return ancestor;
        }
        return null;
    }

    private static List<String> ancestorChain(String id, Map<String, ModInfo> mods) {
        List<String> chain = new ArrayList<>();
        String current = id;
        Set<String> visited = new LinkedHashSet<>();
        while (visited.add(current)) {
            chain.add(current);
            ModInfo mod = mods.get(current);
            if (mod == null || mod.containingModId() == null) return chain;
            current = mod.containingModId();
        }
        throw new DetectionException("Cyclic containing-mod relation at " + current);
    }

    private static String topLevelId(String id, Map<String, ModInfo> mods) {
        List<String> chain = ancestorChain(id, mods);
        return chain.getLast();
    }

    private static String resolveNamespace(String namespace, Map<String, ModInfo> mods,
                                           Map<String, String> metadataNamespaces, Map<String, String> overrides) {
        String override = overrides.get(namespace);
        if (override != null) return override;
        if (mods.containsKey(namespace)) return namespace;
        return metadataNamespaces.get(namespace);
    }

    private static Map<String, String> metadataNamespaces(Map<String, ModInfo> mods) {
        Map<String, Set<String>> declarations = new LinkedHashMap<>();
        for (ModInfo mod : mods.values()) {
            for (String namespace : mod.registryNamespaces()) {
                declarations.computeIfAbsent(namespace, ignored -> new LinkedHashSet<>()).add(mod.id());
            }
        }
        Map<String, String> resolved = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> declaration : declarations.entrySet()) {
            Set<String> topLevelOwners = new LinkedHashSet<>();
            for (String id : declaration.getValue()) topLevelOwners.add(topLevelId(id, mods));
            if (topLevelOwners.size() == 1) resolved.put(declaration.getKey(), declaration.getValue().iterator().next());
        }
        return resolved;
    }

    private static List<String> declaredRegistryNamespaces(ModMetadata metadata) {
        CustomValue value = metadata.getCustomValue(REGISTRY_NAMESPACES_CUSTOM_KEY);
        if (value == null) return List.of();
        try {
            if (value.getType() == CustomValue.CvType.STRING) return validDeclaredNamespaces(List.of(value.getAsString()), metadata);
            if (value.getType() == CustomValue.CvType.ARRAY) {
                List<String> namespaces = new ArrayList<>();
                for (CustomValue element : value.getAsArray()) {
                    if (element.getType() != CustomValue.CvType.STRING) throw new IllegalArgumentException("array element is not a string");
                    namespaces.add(element.getAsString());
                }
                return validDeclaredNamespaces(namespaces, metadata);
            }
            throw new IllegalArgumentException("value is not a string or array");
        } catch (RuntimeException e) {
            DialogAuth.LOGGER.warn("Ignoring invalid {} in mod {}: {}", REGISTRY_NAMESPACES_CUSTOM_KEY, metadata.getId(), e.getMessage());
            return List.of();
        }
    }

    private static List<String> validDeclaredNamespaces(List<String> values, ModMetadata metadata) {
        List<String> namespaces = new ArrayList<>();
        for (String namespace : values) {
            if (!Identifier.isValidNamespace(namespace) || VANILLA_NAMESPACES.contains(namespace)) {
                throw new IllegalArgumentException("invalid registry namespace in " + metadata.getId() + ": " + namespace);
            }
            namespaces.add(namespace);
        }
        return List.copyOf(namespaces);
    }
}
