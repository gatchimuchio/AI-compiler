package aic;

import aic.R8BranchPlacement.LocalBinding;
import aic.R8BranchPlacement.Shape;
import aic.R8BranchPlacement.Site;
import aic.R8MachineIR.*;
import aic.R8Product.Target;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** Exact x86-64 instruction packing from the adopted typed form registry. */
final class R8X86Encoder {
    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger BYTE_MASK = BigInteger.valueOf(255);
    private static final Set<String> BASELINE_FEATURES = Set.of(
            "x86_64", "CMOV", "CX8", "FPU", "FXSR", "MMX", "OSFXSR", "SCE", "SSE", "SSE2");

    private R8X86Encoder() {}

    record Encoded(byte[] pristine, byte[] bytes, BigInteger localMask) {
        Encoded {
            pristine = pristine.clone();
            bytes = bytes.clone();
            Objects.requireNonNull(localMask);
        }

        @Override public byte[] pristine() { return pristine.clone(); }
        @Override public byte[] bytes() { return bytes.clone(); }
    }

    private record Field(int offset, int bytes) {
        BigInteger mask() {
            return lowMask(bytes * 8).shiftLeft(offset * 8);
        }
    }

    private record Rm(int mod, int rm, int sib, int rexB, int rexX,
                      BigInteger displacement, int displacementBytes) {}

    static Encoded encode(Target target, Instruction instruction, Site site,
                          LocalBinding local, BigInteger unresolvedMask,
                          Map<String, String> relocatedRoles) {
        if (target == null) throw new AicException("E_PROFILE_UNKNOWN", "Missing x86 target profile");
        require(instruction != null && site != null, "Missing actual x86 instruction or placed site");
        relocationRequire(unresolvedMask != null && relocatedRoles != null,
                "Missing placed x86 relocation mask or operand binding");
        R8MirForms.Form form = R8MirForms.form(target, instruction.opcodeId());
        if (!form.x86()) throw unsupported("Expected selected x86-64 form");
        validateFeatures(target, instruction, form);
        try {
            return encodeForm(target, instruction, form, site, local, unresolvedMask, relocatedRoles);
        } catch (AicException failure) {
            // For an admitted form, role and physical packing failures are encoding errors.
            if (failure.code.equals("E_CAPABILITY_UNSUPPORTED")) {
                AicException diagnostic = bad(failure.getMessage());
                diagnostic.initCause(failure);
                throw diagnostic;
            }
            throw failure;
        }
    }

    private static void validateFeatures(Target target, Instruction instruction, R8MirForms.Form form) {
        require(instruction.features().equals(form.features()),
                "Actual x86 required features differ from the selected form");
        R8Product.TargetProfile profile = R8Product.current().target(target);
        if (profile == null) throw new AicException("E_PROFILE_UNKNOWN", "Missing x86 target profile: " + target.id);
        Set<String> features = profile.requiredFeatures();
        if (!profile.architecture().equals("x86_64")
                || !(profile.definition().get("isa_baseline") instanceof String baseline)
                || !baseline.contains("x86-64-v1") || !features.containsAll(BASELINE_FEATURES)
                || !form.features().contains("x86-64-v1")) {
            throw unsupported("Selected x86 form requires the admitted x86-64-v1 target baseline");
        }
        for (String feature : form.features()) {
            boolean available = switch (feature) {
                case "x86-64-v1" -> true;
                case "CPUID Fn00000001 EDX.CMOV bit15 (or AMD equivalent extended flag)" -> features.contains("CMOV");
                case "SSE CPUID Fn00000001 EDX bit25", "SSE as prerequisite" -> features.contains("SSE");
                case "SSE2 CPUID Fn00000001 EDX bit26" -> features.contains("SSE2");
                case "approved OS XMM state" -> features.containsAll(Set.of("FXSR", "OSFXSR", "SSE"));
                // Actual execution eligibility stays attached to the unchanged MIR feature declaration.
                case "Actual CPU and OS allow unprivileged CPUID; AMD optional CpuidUserDis may limit user execution (Fn80000021 EAX bit17 reports capability)." -> true;
                default -> false;
            };
            if (!available) throw unsupported("Selected x86 form requires an unadmitted target feature: " + feature);
        }
    }

    private static Encoded encodeForm(Target target, Instruction instruction, R8MirForms.Form form,
                                      Site site, LocalBinding local, BigInteger unresolvedMask,
                                      Map<String, String> relocatedRoles) {
        Map<String, Operand> operands = R8MirForms.roles(target, instruction);
        Instruction selected = R8MirForms.direct(target, form.id(), operands,
                instruction.id(), instruction.sourceIds(), instruction.chargeSiteIds());
        require(instruction.defs().containsAll(selected.defs())
                        && instruction.uses().containsAll(selected.uses())
                        && instruction.implicitEffects().containsAll(selected.implicitEffects()),
                "Actual allocated x86 instruction omits selected register or effect dependencies");
        for (Register register : instruction.defs()) registerCode(register, false);
        for (Register register : instruction.uses()) registerCode(register, false);
        for (Map<String, Object> role : form.roles()) {
            String name = Json.text(role.get("role"));
            Operand operand = operands.get(name);
            if (operand instanceof Reg r) registerCode(r.register(), true);
            if (operand instanceof Mem memory) validateMemory(memory);
            if (operand instanceof Imm immediate) validateImmediateWidth(role, immediate);
        }
        require(site.sectionId() != null && !site.sectionId().isBlank() && site.offset() >= 0
                        && site.length() >= 1 && site.length() <= 15
                        && site.offset() <= Long.MAX_VALUE - site.length(),
                "Invalid placed x86 instruction site");
        Shape shape = R8BranchPlacement.shape(target, instruction);
        require(shape.size() == site.length(), "Placed x86 instruction length differs from selected geometry");
        relocationRequire(unresolvedMask.signum() >= 0 && unresolvedMask.bitLength() <= shape.size() * 8,
                "Unresolved x86 relocation mask exceeds the placed instruction");
        relocationRequire(operands.keySet().containsAll(relocatedRoles.keySet()),
                "Unresolved x86 relocation has no exact selected operand role");

        if (form.specialized()) {
            relocationRequire(local == null, "Specialized TLS form cannot carry a local label patch");
            return specialized(target, form, operands, shape, unresolvedMask, relocatedRoles);
        }
        return ordinary(target, instruction, form, operands, site, shape, local, unresolvedMask, relocatedRoles);
    }

    private static Encoded ordinary(Target target, Instruction instruction, R8MirForms.Form form,
                                    Map<String, Operand> operands, Site site, Shape shape,
                                    LocalBinding local, BigInteger unresolvedMask,
                                    Map<String, String> relocatedRoles) {
        Map<String, Object> packing = Json.object(form.variant().get("packing"));
        byte[] legacy = hexBytes(Json.array(packing.get("legacy_prefix_bytes")));
        validateLegacy(legacy);
        byte[] opcode = hexBytes(Json.array(packing.get("opcode_bytes")));
        require(opcode.length > 0, "Selected x86 opcode is empty");

        int rexW = Boolean.TRUE.equals(packing.get("rex_w")) ? 1 : 0;
        int rexR = 0;
        int rexX = 0;
        int rexB = 0;
        int modrm = -1;
        Rm rm = null;
        String rmRole = null;
        if (packing.get("modrm") != null) {
            Map<String, Object> modrmRule = Json.object(packing.get("modrm"));
            rmRole = Json.text(modrmRule.get("rm_role"));
            rm = rm(operands.get(rmRole));
            int reg;
            if (modrmRule.get("reg_role") != null) {
                reg = registerCode(register(operands, Json.text(modrmRule.get("reg_role"))), true);
                rexR = reg >>> 3;
            } else {
                reg = number(modrmRule.get("reg_digit"));
                require(reg >= 0 && reg < 8, "Invalid selected x86 ModRM opcode extension");
            }
            modrm = (rm.mod() << 6) | ((reg & 7) << 3) | rm.rm();
            rexX = rm.rexX();
            rexB = rm.rexB();
        }

        if (packing.get("opcode_low3_reg_role") != null) {
            require(rm == null && packing.get("opcode_low4_cc_role") == null,
                    "Selected x86 opcode register overlaps another encoded register field");
            String role = Json.text(packing.get("opcode_low3_reg_role"));
            Register register = register(operands, role);
            int code = registerCode(register, true);
            if (form.base().equals("pushpop.gpr64")) {
                require(code != 4, "Explicit RSP is excluded from the adopted push/pop forms");
            }
            patchOpcode(opcode, 7, code & 7);
            rexB = code >>> 3;
        }
        if (packing.get("opcode_low4_cc_role") != null) {
            String role = Json.text(packing.get("opcode_low4_cc_role"));
            Operand value = operands.get(role);
            require(value instanceof Imm, "Selected x86 condition must be an immediate");
            BigInteger condition = ((Imm)value).value();
            require(condition.signum() >= 0 && condition.bitLength() <= 4,
                    "Selected x86 condition selector is outside 0..15");
            patchOpcode(opcode, 15, condition.intValueExact());
        }

        boolean lowByteRex = false;
        for (Operand operand : operands.values()) {
            if (operand instanceof Reg r && r.register().registerClass().equals("GPR")
                    && r.register().widthBits() == 8 && registerCode(r.register(), true) >= 4) {
                lowByteRex = true;
            }
        }
        int rex = (rexW << 3) | (rexR << 2) | (rexX << 1) | rexB;
        var output = new ByteArrayOutputStream(shape.size());
        output.writeBytes(legacy);
        if (rex != 0 || lowByteRex) output.write(0x40 | rex);
        output.writeBytes(opcode);
        if (modrm >= 0) output.write(modrm);
        if (rm != null && rm.sib() >= 0) output.write(rm.sib());

        Map<String, Field> patchFields = new LinkedHashMap<>();
        Field displacement = null;
        if (rm != null && rm.displacementBytes() > 0) {
            displacement = new Field(output.size(), rm.displacementBytes());
            if (relocatedRoles.containsKey(rmRole)) {
                relocationRequire(operands.get(rmRole) instanceof Mem memory && memory.mode().equals("RIP_REL")
                                && rm.displacement().signum() == 0 && displacement.bytes() == 4,
                        "Unresolved x86 memory reference must have a zero RIP-relative disp32 field");
                patchFields.put(rmRole, displacement);
            }
            writeLittle(output, rm.displacement(), displacement.bytes());
        }
        require(sameField(displacement, shape.displacementOffset(), shape.displacementBytes()),
                "Actual x86 displacement offset or width differs from placement");

        Field immediateField = null;
        if (packing.get("immediate_field") != null) {
            Map<String, Object> rule = Json.object(packing.get("immediate_field"));
            String role = Json.text(rule.get("role"));
            int bits = number(rule.get("encoded_bits"));
            require(Set.of(8, 16, 32, 64).contains(bits) && "little".equals(rule.get("endianness")),
                    "Invalid selected x86 immediate byte geometry");
            immediateField = new Field(output.size(), bits / 8);
            Operand value = operands.get(role);
            if (value instanceof Symbol) {
                relocationRequire(relocatedRoles.containsKey(role), "Symbolic x86 immediate lacks its actual relocation");
                patchFields.put(role, immediateField);
                writeLittle(output, ZERO, immediateField.bytes());
            } else {
                require(value instanceof Imm, "Selected x86 immediate operand requires a concrete or symbolic value");
                relocationRequire(!relocatedRoles.containsKey(role),
                        "Concrete x86 immediate cannot acquire an unresolved relocation");
                writeLittle(output, encodedImmediate((Imm)value, rule), immediateField.bytes());
            }
        }
        require(sameField(immediateField, shape.immediateOffset(), shape.immediateBytes()),
                "Actual x86 immediate offset or width differs from placement");

        Field relative = null;
        BigInteger localValue = null;
        if (packing.get("relative_field") != null) {
            Map<String, Object> rule = Json.object(packing.get("relative_field"));
            int bits = number(rule.get("width_bits"));
            require(Set.of(8, 32).contains(bits) && Boolean.TRUE.equals(rule.get("signed")),
                    "Invalid selected x86 relative field geometry");
            require("NEXT_INSTRUCTION".equals(rule.get("anchor")), "Invalid selected x86 relative PC anchor");
            relative = new Field(output.size(), bits / 8);
            Operand operand = operands.get("target");
            if (operand instanceof Label label && label.relocIntentId() == null) {
                relocationRequire(!relocatedRoles.containsKey("target"), "Local x86 label cannot retain an unresolved relocation");
                localValue = localDisplacement(instruction, form, site, label, local, bits);
            } else {
                require(operand instanceof Label || operand instanceof Symbol,
                        "Selected x86 relative target requires an exact symbolic operand");
                relocationRequire(local == null
                                && relocatedRoles.containsKey("target") && !Boolean.TRUE.equals(rule.get("local_only"))
                                && bits == 32,
                        "Unresolved x86 relative target requires its exact rel32 relocation");
                patchFields.put("target", relative);
            }
            writeLittle(output, ZERO, relative.bytes());
        } else {
            relocationRequire(local == null, "Selected x86 instruction has no local relative field");
        }
        require(sameField(relative, shape.relativeOffset(), shape.relativeBytes()),
                "Actual x86 relative field offset or width differs from placement");

        byte[] pristine = output.toByteArray();
        require(pristine.length == shape.size(), "Actual x86 encoding differs from placed length");
        validateRelocations(target, form, operands, patchFields, relocatedRoles, unresolvedMask, pristine);
        if (localValue == null) return new Encoded(pristine, pristine, ZERO);
        byte[] bytes = pristine.clone();
        putLittle(bytes, relative.offset(), relative.bytes(), localValue);
        return new Encoded(pristine, bytes, relative.mask());
    }

    private static Encoded specialized(Target target, R8MirForms.Form form, Map<String, Operand> operands,
                                       Shape shape, BigInteger unresolvedMask, Map<String, String> relocatedRoles) {
        Map<String, Object> rule = Json.object(form.payload().get("specialized_form"));
        require(target.id.equals(rule.get("target")), "Specialized x86 TLS form target differs");
        byte[] bytes;
        Map<String, Field> patchFields = new LinkedHashMap<>();
        switch (form.id()) {
            case "tls.gd.lea.lp64", "tls.gd.call.lp64" -> {
                String role = form.id().equals("tls.gd.lea.lp64") ? "tls_pair_symbol" : "resolver";
                require(operands.get(role) instanceof Symbol, "Specialized x86 TLS GD requires its actual symbol");
                Map<String, Object> relocation = Json.object(rule.get("reloc"));
                relocationRequire(Objects.equals(relocation.get("name"), relocatedRoles.get(role)),
                        "Specialized x86 TLS GD requires its exact adopted object-transition relocation");
                Map<String, Object> field = Json.object(rule.get("field"));
                Field relative = new Field(number(field.get("offset")), number(field.get("width")));
                require(relative.offset() == 4 && relative.bytes() == 4
                                && sameField(relative, shape.relativeOffset(), shape.relativeBytes()),
                        "Specialized x86 TLS GD patch geometry differs");
                bytes = new byte[number(rule.get("size_bytes"))];
                List<Object> fixed = Json.array(rule.get("fixed_bytes"));
                require(fixed.size() == relative.offset() && relative.offset() + relative.bytes() == bytes.length,
                        "Specialized x86 TLS GD fixed prefix or zero patch span differs");
                for (int i = 0; i < fixed.size(); i++) bytes[i] = checkedByte(number(fixed.get(i)));
                patchFields.put(role, relative);
            }
            case "linux.tls.add_tp_rax.fs0" -> bytes = hexBytes(List.of(Json.text(rule.get("bytes")).split(" ")));
            case "windows.tls.teb_vector.gs58" -> {
                Register dest = register(operands, "dest");
                int code = registerCode(dest, true);
                require(dest.registerClass().equals("GPR") && dest.widthBits() == 64
                                && Set.of(0, 1, 2, 8, 9, 10, 11).contains(code),
                        "Actual Windows TLS TEB destination must be an admitted caller-saved GPR64");
                Map<String, Object> rexRule = Json.object(rule.get("rex"));
                require(number(rexRule.get("W")) == 1 && number(rexRule.get("X")) == 0
                                && number(rexRule.get("B")) == 0,
                        "Specialized Windows TLS TEB REX geometry differs");
                var output = new ByteArrayOutputStream(shape.size());
                for (Object prefix : Json.array(rule.get("fixed_prefixes"))) output.write(checkedByte(number(prefix)));
                output.write(0x48 | ((code >>> 3) << 2));
                output.write(checkedByte(number(rule.get("opcode"))));
                output.write(((code & 7) << 3) | 4);
                output.write(checkedByte(number(rule.get("sib"))));
                output.writeBytes(hexBytes(List.of(Json.text(rule.get("disp32_LE")).split(" "))));
                bytes = output.toByteArray();
            }
            default -> throw bad("Unregistered specialized x86 form " + form.id());
        }
        require(bytes.length == shape.size(), "Specialized x86 TLS encoding differs from placement");
        validateRelocations(target, form, operands, patchFields, relocatedRoles, unresolvedMask, bytes);
        return new Encoded(bytes, bytes, ZERO);
    }

    private static Rm rm(Operand operand) {
        if (operand instanceof Reg r) {
            int code = registerCode(r.register(), true);
            return new Rm(3, code & 7, -1, code >>> 3, 0, ZERO, 0);
        }
        require(operand instanceof Mem, "Exact selected x86 ModRM r/m operand unavailable");
        Mem memory = (Mem)operand;
        validateMemory(memory);
        if (memory.mode().equals("RIP_REL")) {
            return new Rm(0, 5, -1, 0, 0, memory.displacement(), 4);
        }
        int base = registerCode(memory.base(), true);
        int low = base & 7;
        BigInteger displacement = memory.displacement();
        int count = displacement.signum() == 0 && low != 5 ? 0 : fitsSigned(displacement, 8) ? 1 : 4;
        int mod = count == 0 ? 0 : count == 1 ? 1 : 2;
        if (low != 4 && memory.index() == null) {
            return new Rm(mod, low, -1, base >>> 3, 0, displacement, count);
        }
        int index = memory.index() == null ? 4 : registerCode(memory.index(), true);
        require(memory.index() == null || index != 4, "RSP cannot be an x86 SIB index");
        int scale = Integer.numberOfTrailingZeros(memory.scale());
        int sib = (scale << 6) | ((index & 7) << 3) | low;
        return new Rm(mod, 4, sib, base >>> 3, memory.index() == null ? 0 : index >>> 3, displacement, count);
    }

    private static void validateMemory(Mem memory) {
        require(fitsSigned(memory.displacement(), 32), "Direct x86 displacement outside signed32");
        if (memory.mode().equals("RIP_REL")) {
            require(memory.base() == null && memory.index() == null && memory.scale() == 1,
                    "RIP-relative x86 memory cannot contain base or index registers");
            return;
        }
        require(Set.of("BASE_ONLY", "DISPLACEMENT", "BASE_INDEX").contains(memory.mode()),
                "Unadmitted direct x86 memory address mode " + memory.mode());
        require(memory.base() != null && memory.base().registerClass().equals("GPR")
                        && memory.base().widthBits() == 64,
                "Direct x86 memory requires an actual GPR64 base");
        registerCode(memory.base(), true);
        if (memory.index() == null) {
            require(memory.scale() == 1, "An absent x86 memory index requires scale one");
        } else {
            require(memory.mode().equals("BASE_INDEX") && memory.index().registerClass().equals("GPR")
                            && memory.index().widthBits() == 64 && registerCode(memory.index(), true) != 4,
                    "Direct x86 memory index requires admitted GPR64 index other than RSP");
        }
        if (memory.mode().equals("BASE_ONLY")) {
            require(memory.displacement().signum() == 0 && memory.index() == null,
                    "BASE_ONLY x86 memory has a displacement or index");
        }
    }

    private static int registerCode(Register register, boolean explicit) {
        require(register != null && register.physical(), "Actual physical x86 register required");
        String name = register.name().toLowerCase(Locale.ROOT);
        int width = register.widthBits();
        if (register.registerClass().equals("XMM")) {
            require(name.matches("xmm(?:[0-9]|1[0-5])") && Set.of(32, 64, 128).contains(width),
                    "Unadmitted x86 XMM register or view " + register.name());
        } else {
            require(register.registerClass().equals("GPR") && Set.of(8, 16, 32, 64).contains(width),
                    "Unadmitted x86 register class or view " + register.registerClass());
            require(!explicit || !Set.of("ah", "bh", "ch", "dh").contains(name),
                    "Explicit legacy high-byte x86 register is outside adopted forms");
            String alias = R8MirForms.alias("x86_64", register);
            if (!name.equals(alias)) {
                require(legacyViewWidth(name) == width, "x86 register alias disagrees with its actual view");
            }
        }
        return R8MirForms.physicalCode("x86_64", register);
    }

    private static int legacyViewWidth(String name) {
        if (Set.of("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "ah", "ch", "dh", "bh").contains(name)
                || name.matches("r(?:[89]|1[0-5])b")) return 8;
        if (Set.of("ax", "cx", "dx", "bx", "sp", "bp", "si", "di").contains(name)
                || name.matches("r(?:[89]|1[0-5])w")) return 16;
        if (Set.of("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi").contains(name)
                || name.matches("r(?:[89]|1[0-5])d")) return 32;
        return 0;
    }

    private static Register register(Map<String, Operand> operands, String role) {
        Operand operand = operands.get(role);
        require(operand instanceof Reg, "Selected x86 encoding register role is absent: " + role);
        return ((Reg)operand).register();
    }

    private static void validateImmediateWidth(Map<String, Object> role, Imm value) {
        Object width = role.get("width_bits");
        require(width != null && value.widthBits() == number(width), "x86 immediate declared width differs from role");
        require(value.signedness().equals("SIGNED") ? fitsSigned(value.value(), value.widthBits())
                        : value.value().signum() >= 0 && value.value().bitLength() <= value.widthBits(),
                "x86 immediate outside its declared bit representation");
    }

    private static BigInteger encodedImmediate(Imm immediate, Map<String, Object> rule) {
        int encodedBits = number(rule.get("encoded_bits"));
        int semanticBits = number(rule.get("semantic_width_bits"));
        require(immediate.widthBits() == semanticBits && encodedBits <= semanticBits,
                "x86 immediate semantic or encoded width differs from selected form");
        require("EXACT_BITPATTERN_AFTER_EXTENSION".equals(rule.get("fit")), "Unknown x86 immediate fit rule");
        BigInteger desired = immediate.value().and(lowMask(semanticBits));
        BigInteger encoded = immediate.value().and(lowMask(encodedBits));
        BigInteger extended = encoded;
        String extension = Json.text(rule.get("extension"));
        if (extension.equals("SIGN_EXTEND")) {
            if (encoded.testBit(encodedBits - 1)) extended = encoded.subtract(ONE.shiftLeft(encodedBits));
        } else {
            require(extension.equals("NONE") && semanticBits == encodedBits, "Unexpected x86 immediate extension rule");
        }
        require(extended.and(lowMask(semanticBits)).equals(desired),
                "Selected x86 immediate extension changes the exact typed bit pattern");
        return encoded;
    }

    private static BigInteger localDisplacement(Instruction instruction, R8MirForms.Form form,
                                                Site site, Label label, LocalBinding local, int bits) {
        relocationRequire(local != null && instruction.id().equals(local.instructionId())
                        && form.id().equals(local.selectedFormId()) && label.labelId().equals(local.targetLabelId())
                        && site.sectionId().equals(label.sectionId()) && site.sectionId().equals(local.sectionId())
                        && site.offset() == local.fromOffset() && local.targetOffset() >= 0,
                "Actual local x86 label binding differs from the placed instruction");
        BigInteger value = BigInteger.valueOf(local.targetOffset())
                .subtract(BigInteger.valueOf(site.offset()).add(BigInteger.valueOf(site.length())));
        relocationRequire(value.equals(BigInteger.valueOf(local.byteDelta())) && fitsSigned(value, bits),
                "Actual local x86 next-PC displacement differs or is out of range");
        return value;
    }

    private static final class Relocations {
        static final Map<String, Map<String, Object>> ROWS = load();

        private static Map<String, Map<String, Object>> load() {
            Map<String, Map<String, Object>> result = new LinkedHashMap<>();
            for (Map<String, Object> row : R8Product.current().linesAsset("DP13_FinalRelocationRegistry.jsonl")) {
                String target = Json.text(row.get("target"));
                if (!Set.of("T-LX", "T-WX", "T-MX").contains(target)) continue;
                String key = target + "/" + Json.text(row.get("name"));
                relocationRequire(result.putIfAbsent(key, row) == null, "Duplicate adopted x86 relocation kind " + key);
            }
            return Map.copyOf(result);
        }
    }

    private static void validateRelocations(Target target, R8MirForms.Form form, Map<String, Operand> operands,
                                            Map<String, Field> patchFields, Map<String, String> relocatedRoles,
                                            BigInteger unresolvedMask, byte[] pristine) {
        BigInteger expectedMask = ZERO;
        for (Map.Entry<String, String> relocation : relocatedRoles.entrySet()) {
            String role = relocation.getKey();
            String kind = relocation.getValue();
            Map<String, Object> row = Relocations.ROWS.get(target.id + "/" + kind);
            relocationRequire(row != null && Json.array(row.get("form_operand_binding")).contains(form.id()),
                    "Relocation is outside the adopted x86 target/form binding: " + kind);
            Map<String, Object> geometry = Json.object(row.get("geometry"));
            Field field = patchFields.get(role);
            if ("ANNOTATION_ZERO_PATCH".equals(geometry.get("field_kind"))) {
                relocationRequire(kind.equals("R_X86_64_TLSDESC_CALL") && role.equals("target") && field == null
                                && form.id().equals("call.indirect/rm64") && pristine.length == 2
                                && (pristine[0] & 255) == 0xff && (pristine[1] & 255) == 0x10,
                        "Actual TLS descriptor call annotation is not the exact FF10 instruction");
                relocationRequire(Json.array(geometry.get("slices")).isEmpty(), "Zero-patch x86 annotation has patch slices");
                continue;
            }
            relocationRequire(field != null && "WHOLE_LE_FIELD".equals(geometry.get("field_kind")),
                    "Relocation lacks the exact selected x86 whole little-endian field: " + role);
            List<Object> slices = Json.array(geometry.get("slices"));
            relocationRequire(slices.size() == 1, "Unexpected adopted x86 relocation slice population");
            Map<String, Object> slice = Json.object(slices.get(0));
            relocationRequire(number(slice.get("instruction_or_field_byte_offset")) == 0
                            && number(slice.get("destination_bit_lsb")) == 0
                            && number(slice.get("value_lsb")) == 0
                            && number(slice.get("width")) == field.bytes() * 8,
                    "Adopted x86 relocation slice does not match actual placed field width");
            Operand operand = operands.get(role);
            boolean relative = operand instanceof Mem || operand instanceof Label || role.equals("target")
                    || form.specialized();
            String anchor = Json.text(geometry.get("pc_anchor"));
            relocationRequire(relative ? Set.of("FIELD_SITE", "NEXT_INSTRUCTION").contains(anchor) : anchor.equals("ABSOLUTE"),
                    "Relocation PC/absolute anchor does not match selected x86 operand field");
            if (kind.equals("R_X86_64_GOTPC32_TLSDESC")) {
                relocationRequire(form.id().equals("lea/64") && role.equals("addr") && operands.get("dest") instanceof Reg r
                                && registerCode(r.register(), true) == 0,
                        "Actual TLS descriptor LEA must select RAX and RIP-relative address");
            }
            int tail = pristine.length - field.offset() - field.bytes();
            if (kind.startsWith("IMAGE_REL_AMD64_REL32")) {
                String expected = "IMAGE_REL_AMD64_REL32" + (tail == 0 ? "" : "_" + tail);
                relocationRequire(tail >= 0 && tail <= 5 && kind.equals(expected),
                        "COFF AMD64 relative relocation suffix differs from actual trailing bytes");
            }
            if (kind.matches("X86_64_RELOC_SIGNED(?:_[124])?")) {
                relocationRequire(tail==0||tail==1||tail==2||tail==4, "Mach-O signed relocation tail is outside the adopted domain");
            }
            relocationRequire(expectedMask.and(field.mask()).signum() == 0,
                    "Overlapping actual x86 unresolved relocation fields");
            expectedMask = expectedMask.or(field.mask());
            for (int i = field.offset(); i < field.offset() + field.bytes(); i++) {
                relocationRequire(pristine[i] == 0, "Unresolved x86 relocation must retain a zero placeholder");
            }
        }
        relocationRequire(relocatedRoles.keySet().containsAll(patchFields.keySet()) && expectedMask.equals(unresolvedMask),
                "Actual x86 unresolved relocation mask differs from placed fields");
    }

    private static boolean sameField(Field field, int offset, int bytes) {
        return field == null ? offset == -1 && bytes == 0 : field.offset() == offset && field.bytes() == bytes;
    }

    private static void patchOpcode(byte[] opcode, int fieldMask, int value) {
        int last = opcode.length - 1;
        int base = opcode[last] & 255;
        require((base & fieldMask) == 0 && value >= 0 && (value & ~fieldMask) == 0,
                "Selected x86 opcode variable bits conflict with fixed opcode bits");
        opcode[last] = (byte)(base | value);
    }

    private static void validateLegacy(byte[] prefix) {
        if (prefix.length == 0) return;
        if (prefix.length == 1 && Set.of(0x66, 0xf0, 0xf2, 0xf3).contains(prefix[0] & 255)) return;
        require(prefix.length == 2 && (prefix[0] & 255) == 0xf0 && (prefix[1] & 255) == 0x66,
                "Unadmitted legacy x86 prefix sequence for ordinary form");
    }

    private static byte[] hexBytes(List<?> fields) {
        byte[] bytes = new byte[fields.size()];
        for (int i = 0; i < fields.size(); i++) {
            String value = Json.text(fields.get(i));
            require(value.matches("[0-9a-fA-F]{2}"), "Invalid adopted x86 byte literal");
            bytes[i] = (byte)Integer.parseInt(value, 16);
        }
        return bytes;
    }

    private static byte checkedByte(int value) {
        require(value >= 0 && value <= 255, "Invalid adopted x86 byte value");
        return (byte)value;
    }

    private static void writeLittle(ByteArrayOutputStream output, BigInteger value, int bytes) {
        for (int i = 0; i < bytes; i++) output.write(value.shiftRight(i * 8).and(BYTE_MASK).intValueExact());
    }

    private static void putLittle(byte[] output, int offset, int bytes, BigInteger value) {
        for (int i = 0; i < bytes; i++) output[offset + i] = (byte)value.shiftRight(i * 8).and(BYTE_MASK).intValueExact();
    }

    private static BigInteger lowMask(int bits) { return ONE.shiftLeft(bits).subtract(ONE); }

    private static boolean fitsSigned(BigInteger value, int bits) {
        BigInteger half = ONE.shiftLeft(bits - 1);
        return value.compareTo(half.negate()) >= 0 && value.compareTo(half) < 0;
    }

    private static int number(Object value) {
        return new BigInteger(Objects.requireNonNull(value).toString()).intValueExact();
    }

    private static void require(boolean condition, String detail) {
        if (!condition) throw bad(detail);
    }

    private static void relocationRequire(boolean condition, String detail) {
        if (!condition) throw new AicException("E_RELOCATION", detail);
    }

    private static AicException bad(String detail) {
        return new AicException("E_ENCODE", detail);
    }

    private static AicException unsupported(String detail) {
        return new AicException("E_CAPABILITY_UNSUPPORTED", detail);
    }
}
