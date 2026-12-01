import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.jetbrains.org.objectweb.asm.ClassReader;
import org.jetbrains.org.objectweb.asm.ClassWriter;
import org.jetbrains.org.objectweb.asm.Opcodes;
import org.jetbrains.org.objectweb.asm.tree.*;

/** Rebuilds the patch catalog metadata from pinned inputs. The APK patch bodies are left intact. */
public final class UnifiedDefaults {
    private static final String PATCH_API = "app/morphe/patcher/patch/PatchKt";
    private static final String FACTORY_ARGS =
            "(Ljava/lang/String;Ljava/lang/String;ZLkotlin/jvm/functions/Function1;)";
    private final String excluded;
    private final Set<String> names = new LinkedHashSet<>();
    private int hiddenGetters;
    private int renamedDefaults;

    private UnifiedDefaults(String excluded) { this.excluded = excluded; }

    private static AbstractInsnNode prev(AbstractInsnNode instruction) {
        do { instruction = instruction.getPrevious(); }
        while (instruction != null && instruction.getOpcode() < 0);
        return instruction;
    }

    private static AbstractInsnNode next(AbstractInsnNode instruction) {
        do { instruction = instruction.getNext(); }
        while (instruction != null && instruction.getOpcode() < 0);
        return instruction;
    }

    private static void require(boolean valid, String message) {
        if (!valid) throw new IllegalStateException(message);
    }

    private void hideNamedGetter(ClassNode owner, FieldInsnNode field) {
        List<MethodNode> matches = new ArrayList<>();
        for (MethodNode method : owner.methods) {
            if ((method.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC)) !=
                (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC) || !method.desc.equals("()" + field.desc)) continue;
            List<AbstractInsnNode> code = new ArrayList<>();
            for (var item : method.instructions) if (item.getOpcode() >= 0) code.add(item);
            if (code.size() == 2 && code.get(0) instanceof FieldInsnNode ref &&
                ref.getOpcode() == Opcodes.GETSTATIC && ref.owner.equals(field.owner) &&
                ref.name.equals(field.name) && code.get(1).getOpcode() == Opcodes.ARETURN) matches.add(method);
        }
        require(matches.size() == 1, "Expected one catalog getter for " + field.name);
        // Package visibility keeps same-package JVM calls valid and excludes the getter from getMethods().
        matches.get(0).access &= ~Opcodes.ACC_PUBLIC;
        hiddenGetters++;
    }

    private boolean editClass(ClassNode owner) {
        boolean edited = false;
        for (MethodNode method : owner.methods) {
            for (var item : method.instructions.toArray()) {
                if (owner.name.endsWith("/GmailChangeAppNamePatchKt") &&
                    item instanceof LdcInsnNode key && "appName".equals(key.cst) &&
                    next(item) instanceof LdcInsnNode value && "Mail".equals(value.cst)) {
                    value.cst = "Gmail";
                    renamedDefaults++;
                    edited = true;
                }
                if (!method.name.equals("<clinit>") || !(item instanceof MethodInsnNode call) ||
                    !PATCH_API.equals(call.owner) || !call.desc.startsWith(FACTORY_ARGS) ||
                    !(call.name.equals("resourcePatch") || call.name.equals("bytecodePatch"))) continue;
                var lambda = prev(call);
                var defaultValue = prev(lambda);
                var description = prev(defaultValue);
                var title = prev(description);
                if (!(title instanceof LdcInsnNode literal) || !(literal.cst instanceof String name)) continue;
                require(lambda instanceof InvokeDynamicInsnNode && description instanceof LdcInsnNode &&
                        (defaultValue.getOpcode() == Opcodes.ICONST_0 || defaultValue.getOpcode() == Opcodes.ICONST_1) &&
                        next(call) instanceof FieldInsnNode && next(call).getOpcode() == Opcodes.PUTSTATIC,
                        "Unexpected factory bytecode in " + owner.name);
                require(names.add(name), "Duplicate public patch name " + name);
                if (name.equals(excluded)) {
                    hideNamedGetter(owner, (FieldInsnNode) next(call));
                    edited = true;
                } else if (defaultValue.getOpcode() == Opcodes.ICONST_0) {
                    method.instructions.set(defaultValue, new InsnNode(Opcodes.ICONST_1));
                    edited = true;
                }
            }
        }
        return edited;
    }

    public static void main(String[] args) throws Exception {
        var tool = new UnifiedDefaults(args[1]);
        try (var files = Files.walk(Path.of(args[0]))) {
            for (Path classFile : files.filter(p -> p.toString().endsWith(".class")).sorted().toList()) {
                var reader = new ClassReader(Files.readAllBytes(classFile));
                var node = new ClassNode();
                reader.accept(node, 0);
                if (tool.editClass(node)) {
                    var writer = new ClassWriter(reader, 0);
                    node.accept(writer);
                    Files.write(classFile, writer.toByteArray());
                }
            }
        }
        require(tool.names.size() == 14 && tool.names.contains(tool.excluded) &&
                tool.hiddenGetters == 1 && tool.renamedDefaults == 1, "Unexpected input catalog: " + tool.names);
        tool.names.remove(tool.excluded);
        tool.names.forEach(name -> System.out.println("selected: " + name));
    }
}
