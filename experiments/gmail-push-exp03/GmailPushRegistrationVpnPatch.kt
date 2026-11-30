package org.ungoogled.patches.gmail

import app.morphe.patcher.extensions.InstructionExtensions.addInstructionsWithLabels
import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.BytecodePatch
import app.morphe.patcher.patch.BytecodePatchContext
import app.morphe.patcher.patch.Compatibility
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.util.smali.ExternalLabel
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction21s
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.reference.StringReference

private const val GMAIL_RELEASE = "2026.11.02.1012472355.Release"
private const val GMAIL_VERSION_CODE = "66160055"

@Suppress("unused")
val gmailPushRegistrationVpnPatch: BytecodePatch = bytecodePatch(
    name = "Allow Gmail push registration over VPN",
    description = "Allows the Gmail push registration job to run on a validated VPN connection.",
    default = false,
) {
    compatibleWith(
        Compatibility(
            name = "Gmail",
            packageName = "com.google.android.gm",
            apkFileType = ApkFileType.APKM,
            targets = listOf(AppTarget(version = GMAIL_RELEASE)),
        ),
    )
    category("microG-RE")
    execute {
        allowVpnForGnpRegistration()
    }
}

/**
 * Gmail 66160055. WorkManager may run the GNP account registration job over a
 * validated VPN. Android still selects the network. All other jobs retain the
 * original NetworkRequest, including its default NOT_VPN predicate.
 */
private fun BytecodePatchContext.allowVpnForGnpRegistration() {
    if (packageMetadata.versionName != GMAIL_RELEASE || packageMetadata.versionCode != GMAIL_VERSION_CODE) {
        throw PatchException("This patch requires Gmail $GMAIL_RELEASE (version code $GMAIL_VERSION_CODE)")
    }
    val registration = mutableClassDefBy("Lawqz;")
    val keyField = "Lawqz;->p:Ljava/lang/String;"
    val init = registration.methods.singleOrNull { it.name == "<init>" }
    val initCode = init?.implementation?.instructions?.toList().orEmpty()
    val keyIndex = initCode.indices.singleOrNull {
        val literal = (initCode[it] as? ReferenceInstruction)?.reference as? StringReference
        literal?.string == "GNP_REGISTRATION"
    }
    val keyWrite = keyIndex?.let { initCode.getOrNull(it + 1) }
    val getter = registration.methods.singleOrNull {
        it.name == "e" && it.parameterTypes.isEmpty() && it.returnType == "Ljava/lang/String;"
    }?.implementation?.instructions?.toList().orEmpty()
    if (!AccessFlags.FINAL.isSet(registration.accessFlags) || "Lawoc;" !in registration.interfaces ||
        keyWrite?.opcode != Opcode.IPUT_OBJECT ||
        (keyWrite as? ReferenceInstruction)?.reference.toString() != keyField ||
        getter.size != 2 || getter[0].opcode != Opcode.IGET_OBJECT ||
        (getter[0] as? ReferenceInstruction)?.reference.toString() != keyField ||
        getter[1].opcode != Opcode.RETURN_OBJECT) {
        throw PatchException("EXP-03: Gmail registration job identity changed")
    }

    val scheduler = mutableClassDefBy("Lawoj;")
    if (scheduler.instanceFields.none { it.name == "b" && it.type == "Lawoc;" }) {
        throw PatchException("EXP-03: scheduler no longer captures the notification job")
    }
    val method = scheduler.methods.singleOrNull {
        it.name == "b" && it.parameterTypes.map(CharSequence::toString) == listOf("Ljava/lang/Object;") &&
            it.returnType == "Ljava/lang/Object;"
    } ?: throw PatchException("EXP-03: Gmail notification worker scheduler not found")
    val implementation = method.implementation ?: throw PatchException("EXP-03: scheduler has no code")
    val code = implementation.instructions.toList()
    val builder = "Landroid/net/NetworkRequest\$Builder;"
    val constructor = code.indices.singleOrNull { index ->
        code[index].opcode == Opcode.INVOKE_DIRECT &&
            (code[index] as? ReferenceInstruction)?.reference.toString() == "${builder}-><init>()V"
    } ?: throw PatchException("EXP-03: expected a unique NetworkRequest.Builder constructor")
    fun isCall(i: Int, descriptor: String, vararg registers: Int): Boolean {
        val call = code.getOrNull(i) as? Instruction35c ?: return false
        return call.opcode == Opcode.INVOKE_VIRTUAL && call.reference.toString() == descriptor &&
            call.registerCount == registers.size && call.registerC == registers[0] &&
            (registers.size == 1 || call.registerD == registers[1])
    }
    fun isCapability(i: Int, value: Int): Boolean {
        val load = code.getOrNull(i) as? Instruction21s ?: return false
        val result = code.getOrNull(i + 2) as? OneRegisterInstruction ?: return false
        return load.opcode == Opcode.CONST_16 && load.registerA == 6 && load.narrowLiteral == value &&
            isCall(i + 1, "${builder}->addCapability(I)${builder}", 4, 6) &&
            result.opcode == Opcode.MOVE_RESULT_OBJECT && result.registerA == 4
    }
    val allocation = code.getOrNull(constructor - 1)
    val initBuilder = code[constructor] as? Instruction35c
    if (implementation.registerCount != 10 || allocation?.opcode != Opcode.NEW_INSTANCE ||
        (allocation as? ReferenceInstruction)?.reference.toString() != builder ||
        (allocation as? OneRegisterInstruction)?.registerA != 4 ||
        initBuilder?.registerCount != 1 || initBuilder.registerC != 4 ||
        !isCapability(constructor + 1, 12) || !isCapability(constructor + 4, 16) ||
        !isCall(constructor + 7, "${builder}->build()Landroid/net/NetworkRequest;", 4)) {
        throw PatchException("EXP-03: Gmail registration network request changed")
    }

    // At this point the original code unconditionally overwrites v6 with 12.
    // Read the coroutine's captured job directly so the guard uses its actual type.
    val firstCapability = constructor + 1
    method.addInstructionsWithLabels(
        firstCapability,
        """
            iget-object v6, p0, Lawoj;->b:Lawoc;
            instance-of v6, v6, Lawqz;
            if-eqz v6, :original_request
            const/16 v6, 0xf
            invoke-virtual {v4, v6}, ${builder}->removeCapability(I)${builder}
        """.trimIndent(),
        ExternalLabel("original_request", code[firstCapability]),
    )
}
