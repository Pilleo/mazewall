// @ref: docs/architecture/portals.md
package dev.mazewall.portal.processor.internal;

import dev.mazewall.portal.spi.schema.BoundaryTypes;
import dev.mazewall.portal.spi.schema.BoundaryTypes.Kind;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Emits pure zero-reflection static Java encode and decode helper methods for every supported
 * {@link BoundaryTypes.Kind}.
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Zero reflection tokens ({@code Class.forName}, {@code getMethod}, {@code enumConstants},
 *       {@code enumValue(}, {@code MethodHandles} never appear); enums emit compile-time sorted
 *       static {@code switch} statements.</li>
 *   <li>Recursive deferred {@code kotlin.jvm.functions.Function0<T>} DTO construction whenever
 *       {@link BoundaryTypes#containsRecord(Kind)} is true, strictly before
 *       {@code reader.requireExhausted()}.</li>
 *   <li>Canonical wire parity with {@code PortalCodec}, {@code PortalRichCodec},
 *       {@code PortalRequestWriter}, and {@code PortalAuxiliaryCodec}.</li>
 * </ul>
 */
public final class PortalNativeCodecJavaEmitter {
    private static final String FN0 = "kotlin.jvm.functions.Function0";
    private static final String READER = "dev.mazewall.portal.wire.PortalCodec.Reader";
    private static final String WRITER = "dev.mazewall.portal.wire.PortalRequestWriter";
    private static final String CODEC = "dev.mazewall.portal.wire.PortalCodec";
    private static final String RICH = "dev.mazewall.portal.wire.PortalRichCodec";
    private static final String AUX = "dev.mazewall.portal.wire.PortalAuxiliaryCodec";
    private static final String MALFORMED = "dev.mazewall.portal.PortalMalformedPayloadException";

    private final Map<String, String> helperNames = new LinkedHashMap<>();
    private final List<String> helperBodies = new ArrayList<>();
    private int counter = 0;

    public String ensureEncodeHelper(Kind kind, boolean nullable) {
        if (!nullable && kind instanceof Kind.NullableT n) {
            return ensureEncodeHelper(n.getElement(), true);
        }
        String key = "enc:" + nullable + ":" + shapeKey(kind);
        String existing = helperNames.get(key);
        if (existing != null) {
            return existing;
        }
        String name = "encode_" + (counter++);
        helperNames.put(key, name);
        String body = buildEncodeHelper(name, kind, nullable);
        helperBodies.add(body);
        return name;
    }

    public String ensureDecodeHelper(Kind kind, boolean nullable) {
        if (!nullable && kind instanceof Kind.NullableT n) {
            return ensureDecodeHelper(n.getElement(), true);
        }
        String key = "dec:" + nullable + ":" + shapeKey(kind);
        String existing = helperNames.get(key);
        if (existing != null) {
            return existing;
        }
        String name = "decode_" + (counter++);
        helperNames.put(key, name);
        String body = buildDecodeHelper(name, kind, nullable);
        helperBodies.add(body);
        return name;
    }

    public String ensureDeferredDecodeHelper(Kind kind, boolean nullable) {
        if (!nullable && kind instanceof Kind.NullableT n) {
            return ensureDeferredDecodeHelper(n.getElement(), true);
        }
        String key = "def:" + nullable + ":" + shapeKey(kind);
        String existing = helperNames.get(key);
        if (existing != null) {
            return existing;
        }
        String name = "decodeDeferred_" + (counter++);
        helperNames.put(key, name);
        String body = buildDeferredDecodeHelper(name, kind, nullable);
        helperBodies.add(body);
        return name;
    }

    public List<String> helperBodies() {
        return List.copyOf(helperBodies);
    }

    public static String javaBoxedType(Kind kind) {
        if (kind instanceof Kind.BooleanT) return "java.lang.Boolean";
        if (kind instanceof Kind.ByteT) return "java.lang.Byte";
        if (kind instanceof Kind.ShortT) return "java.lang.Short";
        if (kind instanceof Kind.IntT) return "java.lang.Integer";
        if (kind instanceof Kind.LongT) return "java.lang.Long";
        if (kind instanceof Kind.FloatT) return "java.lang.Float";
        if (kind instanceof Kind.DoubleT) return "java.lang.Double";
        if (kind instanceof Kind.CharT) return "java.lang.Character";
        if (kind instanceof Kind.StringT) return "java.lang.String";
        if (kind instanceof Kind.BytesT) return "byte[]";
        if (kind instanceof Kind.IntArrayT) return "int[]";
        if (kind instanceof Kind.LongArrayT) return "long[]";
        if (kind instanceof Kind.FloatArrayT) return "float[]";
        if (kind instanceof Kind.DoubleArrayT) return "double[]";
        if (kind instanceof Kind.UuidT) return "java.util.UUID";
        if (kind instanceof Kind.InstantT) return "java.time.Instant";
        if (kind instanceof Kind.LocalDateT) return "java.time.LocalDate";
        if (kind instanceof Kind.LocalTimeT) return "java.time.LocalTime";
        if (kind instanceof Kind.LocalDateTimeT) return "java.time.LocalDateTime";
        if (kind instanceof Kind.OffsetDateTimeT) return "java.time.OffsetDateTime";
        if (kind instanceof Kind.ZonedDateTimeT) return "java.time.ZonedDateTime";
        if (kind instanceof Kind.DurationT) return "java.time.Duration";
        if (kind instanceof Kind.PeriodT) return "java.time.Period";
        if (kind instanceof Kind.UriT) return "java.net.URI";
        if (kind instanceof Kind.BigDecimalT) return "java.math.BigDecimal";
        if (kind instanceof Kind.BigIntegerT) return "java.math.BigInteger";
        if (kind instanceof Kind.EnumT e) return e.getTypeName().getCanonicalName();
        if (kind instanceof Kind.EmptyObjectT o) return o.getTypeName().getCanonicalName();
        if (kind instanceof Kind.RecordT r) return r.getTypeName().getCanonicalName();
        if (kind instanceof Kind.SealedT s) return s.getTypeName().getCanonicalName();
        if (kind instanceof Kind.NullableT n) return javaBoxedType(n.getElement());
        if (kind instanceof Kind.OptionalT o) return "java.util.Optional<" + javaBoxedType(o.getElement()) + ">";
        if (kind instanceof Kind.ListT l) return "java.util.List<" + javaBoxedType(l.getElement()) + ">";
        if (kind instanceof Kind.SetT s) return "java.util.Set<" + javaBoxedType(s.getElement()) + ">";
        if (kind instanceof Kind.MapT m) {
            return "java.util.Map<" + javaBoxedType(m.getKey()) + ", " + javaBoxedType(m.getValue()) + ">";
        }
        if (kind instanceof Kind.ReadFd) return "dev.mazewall.portal.Capability.ReadFd";
        if (kind instanceof Kind.Blob) return "dev.mazewall.portal.PortalBlob";
        if (kind instanceof Kind.InputSnapshot) return "java.io.InputStream";
        if (kind instanceof Kind.UnitT) return "java.lang.Void";
        throw new IllegalArgumentException("Unsupported Path A boundary kind: " + kind);
    }

    public static String javaPrimitiveType(Kind kind) {
        if (kind instanceof Kind.BooleanT) return "boolean";
        if (kind instanceof Kind.ByteT) return "byte";
        if (kind instanceof Kind.ShortT) return "short";
        if (kind instanceof Kind.IntT) return "int";
        if (kind instanceof Kind.LongT) return "long";
        if (kind instanceof Kind.FloatT) return "float";
        if (kind instanceof Kind.DoubleT) return "double";
        if (kind instanceof Kind.CharT) return "char";
        return javaBoxedType(kind);
    }

    public static String escapeJavaString(String raw) {
        StringBuilder sb = new StringBuilder(raw.length() + 4);
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            switch (ch) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20 || ch > 0x7E) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.toString();
    }

    private String buildEncodeHelper(String name, Kind kind, boolean nullable) {
        String type = javaBoxedType(kind);
        StringBuilder sb = new StringBuilder();
        sb.append("    private static void ").append(name).append('(')
                .append(WRITER).append(" _w, ").append(type).append(" _v) {\n");
        if (nullable) {
            String nonNullHelper = ensureEncodeHelper(kind, false);
            sb.append("        if (_v == null) {\n")
                    .append("            _w.writeBoolean(false);\n")
                    .append("            return;\n")
                    .append("        }\n")
                    .append("        _w.writeBoolean(true);\n")
                    .append("        ").append(nonNullHelper).append("(_w, _v);\n")
                    .append("    }\n");
            return sb.toString();
        }
        sb.append("        java.util.Objects.requireNonNull(_v, \"non-null portal value was null\");\n");
        emitEncodeNonNullBody(sb, kind);
        sb.append("    }\n");
        return sb.toString();
    }

    private void emitEncodeNonNullBody(StringBuilder sb, Kind kind) {
        if (kind instanceof Kind.BooleanT) {
            sb.append("        _w.writeBoolean(_v);\n");
        } else if (kind instanceof Kind.ByteT) {
            sb.append("        _w.writeByte(_v);\n");
        } else if (kind instanceof Kind.ShortT) {
            sb.append("        _w.writeShort(_v);\n");
        } else if (kind instanceof Kind.IntT) {
            sb.append("        _w.writeInt(_v);\n");
        } else if (kind instanceof Kind.LongT) {
            sb.append("        _w.writeLong(_v);\n");
        } else if (kind instanceof Kind.FloatT) {
            sb.append("        _w.writeFloat(_v);\n");
        } else if (kind instanceof Kind.DoubleT) {
            sb.append("        _w.writeDouble(_v);\n");
        } else if (kind instanceof Kind.CharT) {
            sb.append("        _w.writeChar(_v);\n");
        } else if (kind instanceof Kind.StringT) {
            sb.append("        _w.string(_v);\n");
        } else if (kind instanceof Kind.BytesT) {
            sb.append("        _w.bytes(_v);\n");
        } else if (kind instanceof Kind.UuidT) {
            sb.append("        _w.uuid(_v);\n");
        } else if (kind instanceof Kind.InstantT) {
            sb.append("        _w.instant(_v);\n");
        } else if (kind instanceof Kind.BigIntegerT) {
            sb.append("        _w.bigInteger(_v);\n");
        } else if (kind instanceof Kind.IntArrayT) {
            sb.append("        _w.intArray(_v);\n");
        } else if (kind instanceof Kind.LongArrayT) {
            sb.append("        _w.longArray(_v);\n");
        } else if (kind instanceof Kind.FloatArrayT) {
            sb.append("        _w.floatArray(_v);\n");
        } else if (kind instanceof Kind.DoubleArrayT) {
            sb.append("        _w.doubleArray(_v);\n");
        } else if (isToStringKind(kind)) {
            sb.append("        _w.string(_v.toString());\n");
        } else if (kind instanceof Kind.EmptyObjectT) {
            // Empty singleton writes zero payload bytes (non-null already verified above).
        } else if (kind instanceof Kind.EnumT e) {
            emitEncodeEnum(sb, e);
        } else if (kind instanceof Kind.RecordT r) {
            for (Kind.Component comp : r.getComponents()) {
                String compHelper = ensureEncodeHelper(comp.getKind(), false);
                sb.append("        ").append(compHelper).append("(_w, ").append(readComponentExpr("_v", comp)).append(");\n");
            }
        } else if (kind instanceof Kind.SealedT s) {
            emitEncodeSealed(sb, s);
        } else if (kind instanceof Kind.OptionalT o) {
            String elemHelper = ensureEncodeHelper(o.getElement(), false);
            sb.append("        if (_v.isPresent()) {\n")
                    .append("            _w.writeBoolean(true);\n")
                    .append("            ").append(elemHelper).append("(_w, _v.get());\n")
                    .append("        } else {\n")
                    .append("            _w.writeBoolean(false);\n")
                    .append("        }\n");
        } else if (kind instanceof Kind.ListT l) {
            String elemHelper = ensureEncodeHelper(l.getElement(), false);
            sb.append("        _w.list(_v, _e -> {\n")
                    .append("            ").append(elemHelper).append("(_w, _e);\n")
                    .append("            return kotlin.Unit.INSTANCE;\n")
                    .append("        });\n");
        } else if (kind instanceof Kind.SetT s) {
            String elemHelper = ensureEncodeHelper(s.getElement(), false);
            sb.append("        _w.set(_v, _e -> {\n")
                    .append("            ").append(elemHelper).append("(_w, _e);\n")
                    .append("            return kotlin.Unit.INSTANCE;\n")
                    .append("        });\n");
        } else if (kind instanceof Kind.MapT m) {
            String keyHelper = ensureEncodeHelper(m.getKey(), false);
            String valHelper = ensureEncodeHelper(m.getValue(), false);
            sb.append("        _w.map(_v, _k -> {\n")
                    .append("            ").append(keyHelper).append("(_w, _k);\n")
                    .append("            return kotlin.Unit.INSTANCE;\n")
                    .append("        }, _mv -> {\n")
                    .append("            ").append(valHelper).append("(_w, _mv);\n")
                    .append("            return kotlin.Unit.INSTANCE;\n")
                    .append("        });\n");
        } else {
            throw new IllegalArgumentException("Unsupported Path A encode kind: " + kind);
        }
    }

    private void emitEncodeEnum(StringBuilder sb, Kind.EnumT enumKind) {
        List<String> wireNames = enumKind.getWireNames();
        if (wireNames.isEmpty()) {
            sb.append("        throw new java.lang.IllegalArgumentException(\"unknown enum constant: \" + _v);\n");
            return;
        }
        sb.append("        switch (_v) {\n");
        for (int i = 0; i < wireNames.size(); i++) {
            sb.append("            case ").append(wireNames.get(i)).append(" -> _w.varint(").append(i).append(");\n");
        }
        sb.append("        }\n");
    }

    private void emitEncodeSealed(StringBuilder sb, Kind.SealedT sealed) {
        List<Kind.Subtype> subtypes = sealed.getSubtypes();
        for (int i = 0; i < subtypes.size(); i++) {
            Kind.Subtype sub = subtypes.get(i);
            String subType = javaBoxedType(sub.getKind());
            String subHelper = ensureEncodeHelper(sub.getKind(), false);
            sb.append(i == 0 ? "        if (_v instanceof " : "        } else if (_v instanceof ")
                    .append(subType).append(" _sub) {\n")
                    .append("            _w.varint(").append(sub.getTag()).append(");\n")
                    .append("            ").append(subHelper).append("(_w, _sub);\n");
        }
        sb.append("        } else {\n")
                .append("            throw new java.lang.IllegalArgumentException(\"unexpected sealed subtype for ")
                .append(escapeJavaString(sealed.getTypeName().getCanonicalName()))
                .append("\");\n")
                .append("        }\n");
    }

    private String buildDecodeHelper(String name, Kind kind, boolean nullable) {
        String type = javaBoxedType(kind);
        StringBuilder sb = new StringBuilder();
        sb.append("    private static ").append(type).append(' ').append(name)
                .append('(').append(READER).append(" _r) {\n");
        if (nullable) {
            String nonNullHelper = ensureDecodeHelper(kind, false);
            sb.append("        if (!_r.readBoolean()) {\n")
                    .append("            return null;\n")
                    .append("        }\n")
                    .append("        return ").append(nonNullHelper).append("(_r);\n")
                    .append("    }\n");
            return sb.toString();
        }
        emitDecodeNonNullBody(sb, kind);
        sb.append("    }\n");
        return sb.toString();
    }

    private void emitDecodeNonNullBody(StringBuilder sb, Kind kind) {
        if (kind instanceof Kind.BooleanT) {
            sb.append("        return _r.readBoolean();\n");
        } else if (kind instanceof Kind.ByteT) {
            sb.append("        return _r.readByte();\n");
        } else if (kind instanceof Kind.ShortT) {
            sb.append("        return _r.readShort();\n");
        } else if (kind instanceof Kind.IntT) {
            sb.append("        return _r.readInt();\n");
        } else if (kind instanceof Kind.LongT) {
            sb.append("        return _r.readLong();\n");
        } else if (kind instanceof Kind.FloatT) {
            sb.append("        return _r.readFloat();\n");
        } else if (kind instanceof Kind.DoubleT) {
            sb.append("        return _r.readDouble();\n");
        } else if (kind instanceof Kind.CharT) {
            sb.append("        return _r.readChar();\n");
        } else if (kind instanceof Kind.StringT) {
            sb.append("        return _r.string();\n");
        } else if (kind instanceof Kind.BytesT) {
            sb.append("        return _r.bytes();\n");
        } else if (kind instanceof Kind.UuidT) {
            sb.append("        return _r.uuid();\n");
        } else if (kind instanceof Kind.InstantT) {
            sb.append("        return _r.instant();\n");
        } else if (kind instanceof Kind.BigDecimalT) {
            sb.append("        return _r.bigDecimal();\n");
        } else if (kind instanceof Kind.LocalDateT) {
            sb.append("        return ").append(RICH).append(".localDate(_r);\n");
        } else if (kind instanceof Kind.LocalTimeT) {
            sb.append("        return ").append(RICH).append(".localTime(_r);\n");
        } else if (kind instanceof Kind.LocalDateTimeT) {
            sb.append("        return ").append(RICH).append(".localDateTime(_r);\n");
        } else if (kind instanceof Kind.OffsetDateTimeT) {
            sb.append("        return ").append(RICH).append(".offsetDateTime(_r);\n");
        } else if (kind instanceof Kind.ZonedDateTimeT) {
            sb.append("        return ").append(RICH).append(".zonedDateTime(_r);\n");
        } else if (kind instanceof Kind.DurationT) {
            sb.append("        return ").append(RICH).append(".duration(_r);\n");
        } else if (kind instanceof Kind.PeriodT) {
            sb.append("        return ").append(RICH).append(".period(_r);\n");
        } else if (kind instanceof Kind.UriT) {
            sb.append("        return ").append(RICH).append(".uri(_r);\n");
        } else if (kind instanceof Kind.BigIntegerT) {
            sb.append("        return ").append(RICH).append(".bigInteger(_r);\n");
        } else if (kind instanceof Kind.IntArrayT) {
            sb.append("        return ").append(RICH).append(".intArray(_r);\n");
        } else if (kind instanceof Kind.LongArrayT) {
            sb.append("        return ").append(RICH).append(".longArray(_r);\n");
        } else if (kind instanceof Kind.FloatArrayT) {
            sb.append("        return ").append(RICH).append(".floatArray(_r);\n");
        } else if (kind instanceof Kind.DoubleArrayT) {
            sb.append("        return ").append(RICH).append(".doubleArray(_r);\n");
        } else if (kind instanceof Kind.Blob) {
            sb.append("        return ").append(AUX).append(".portalBlob(_r);\n");
        } else if (kind instanceof Kind.InputSnapshot snap) {
            sb.append("        return ").append(AUX).append(".inputSnapshot(_r, ")
                    .append(snap.getMaximumBytes()).append(");\n");
        } else if (kind instanceof Kind.EmptyObjectT obj) {
            sb.append("        return ").append(obj.getTypeName().getCanonicalName()).append(".INSTANCE;\n");
        } else if (kind instanceof Kind.EnumT e) {
            emitDecodeEnum(sb, e);
        } else if (kind instanceof Kind.OptionalT o) {
            String elemHelper = ensureDecodeHelper(o.getElement(), false);
            sb.append("        if (!_r.readBoolean()) {\n")
                    .append("            return java.util.Optional.empty();\n")
                    .append("        }\n")
                    .append("        return java.util.Optional.of(").append(elemHelper).append("(_r));\n");
        } else if (kind instanceof Kind.SealedT s) {
            emitDecodeSealed(sb, s);
        } else if (kind instanceof Kind.ListT l) {
            String elemType = javaBoxedType(l.getElement());
            String elemHelper = ensureDecodeHelper(l.getElement(), false);
            sb.append("        int _count = _r.collectionCount();\n")
                    .append("        java.util.ArrayList<").append(elemType).append("> _list = new java.util.ArrayList<>(_count);\n")
                    .append("        for (int _i = 0; _i < _count; _i++) {\n")
                    .append("            _list.add(").append(elemHelper).append("(_r));\n")
                    .append("        }\n")
                    .append("        return java.util.Collections.unmodifiableList(_list);\n");
        } else if (kind instanceof Kind.SetT s) {
            String elemHelper = ensureDecodeHelper(s.getElement(), false);
            sb.append("        return _r.set(() -> ").append(elemHelper).append("(_r));\n");
        } else if (kind instanceof Kind.MapT m) {
            String keyHelper = ensureDecodeHelper(m.getKey(), false);
            String valHelper = ensureDecodeHelper(m.getValue(), false);
            sb.append("        return _r.map(() -> ").append(keyHelper).append("(_r), () -> ")
                    .append(valHelper).append("(_r));\n");
        } else {
            throw new IllegalArgumentException("Unsupported eager Path A decode kind: " + kind);
        }
    }

    private void emitDecodeEnum(StringBuilder sb, Kind.EnumT e) {
        String canon = e.getTypeName().getCanonicalName();
        String binaryEsc = escapeJavaString(e.getTypeName().getBinaryName());
        List<String> wireNames = e.getWireNames();
        sb.append("        return switch (_r.varint()) {\n");
        for (int i = 0; i < wireNames.size(); i++) {
            sb.append("            case ").append(i).append(" -> ").append(canon).append('.').append(wireNames.get(i)).append(";\n");
        }
        sb.append("            default -> throw new ").append(MALFORMED)
                .append("(\"unknown enum constant ordinal for ").append(binaryEsc).append("\", null, null);\n")
                .append("        };\n");
    }

    private void emitDecodeSealed(StringBuilder sb, Kind.SealedT sealed) {
        sb.append("        return switch (_r.varint()) {\n");
        for (Kind.Subtype sub : sealed.getSubtypes()) {
            String subHelper = ensureDecodeHelper(sub.getKind(), false);
            sb.append("            case ").append(sub.getTag()).append(" -> ").append(subHelper).append("(_r);\n");
        }
        sb.append("            default -> throw new ").append(MALFORMED)
                .append("(\"sealed subtype tag out of range for ")
                .append(escapeJavaString(sealed.getTypeName().getCanonicalName()))
                .append("\", null, null);\n")
                .append("        };\n");
    }

    private String buildDeferredDecodeHelper(String name, Kind kind, boolean nullable) {
        String type = javaBoxedType(kind);
        String fnType = FN0 + "<" + type + ">";
        StringBuilder sb = new StringBuilder();
        sb.append("    private static ").append(fnType).append(' ').append(name)
                .append('(').append(READER).append(" _r) {\n");
        if (nullable) {
            String nonNullHelper = ensureDeferredDecodeHelper(kind, false);
            sb.append("        if (!_r.readBoolean()) {\n")
                    .append("            return () -> null;\n")
                    .append("        }\n")
                    .append("        return ").append(nonNullHelper).append("(_r);\n")
                    .append("    }\n");
            return sb.toString();
        }
        if (!BoundaryTypes.INSTANCE.containsRecord(kind)) {
            String eagerHelper = ensureDecodeHelper(kind, false);
            sb.append("        final ").append(type).append(" _v = ").append(eagerHelper).append("(_r);\n")
                    .append("        return () -> _v;\n")
                    .append("    }\n");
            return sb.toString();
        }
        emitDeferredNonNullBody(sb, kind, type);
        sb.append("    }\n");
        return sb.toString();
    }

    private void emitDeferredNonNullBody(StringBuilder sb, Kind kind, String type) {
        if (kind instanceof Kind.RecordT r) {
            List<Kind.Component> comps = r.getComponents();
            for (int i = 0; i < comps.size(); i++) {
                Kind.Component comp = comps.get(i);
                String compNameEsc = escapeJavaString(comp.getName());
                if (BoundaryTypes.INSTANCE.containsRecord(comp.getKind())) {
                    String defHelper = ensureDeferredDecodeHelper(comp.getKind(), false);
                    String compType = javaBoxedType(comp.getKind());
                    sb.append("        final ").append(FN0).append('<').append(compType).append("> _c").append(i)
                            .append(" = _r.inContext(\"").append(compNameEsc).append("\", () -> ")
                            .append(defHelper).append("(_r));\n");
                } else {
                    String decHelper = ensureDecodeHelper(comp.getKind(), false);
                    String compType = javaBoxedType(comp.getKind());
                    sb.append("        final ").append(compType).append(" _c").append(i)
                            .append(" = _r.inContext(\"").append(compNameEsc).append("\", () -> ")
                            .append(decHelper).append("(_r));\n");
                }
            }
            sb.append("        return () -> new ").append(r.getTypeName().getCanonicalName()).append('(');
            for (int i = 0; i < comps.size(); i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append("_c").append(i);
                if (BoundaryTypes.INSTANCE.containsRecord(comps.get(i).getKind())) {
                    sb.append(".invoke()");
                }
            }
            sb.append(");\n");
        } else if (kind instanceof Kind.SealedT s) {
            sb.append("        return switch (_r.varint()) {\n");
            for (Kind.Subtype sub : s.getSubtypes()) {
                sb.append("            case ").append(sub.getTag()).append(" -> {\n");
                if (BoundaryTypes.INSTANCE.containsRecord(sub.getKind())) {
                    String subDef = ensureDeferredDecodeHelper(sub.getKind(), false);
                    String subType = javaBoxedType(sub.getKind());
                    sb.append("                final ").append(FN0).append('<').append(subType).append("> _t = ")
                            .append(subDef).append("(_r);\n")
                            .append("                yield (").append(FN0).append('<').append(type).append(">) _t::invoke;\n");
                } else {
                    String subDec = ensureDecodeHelper(sub.getKind(), false);
                    String subType = javaBoxedType(sub.getKind());
                    sb.append("                final ").append(subType).append(" _v = ").append(subDec).append("(_r);\n")
                            .append("                yield (").append(FN0).append('<').append(type).append(">) () -> _v;\n");
                }
                sb.append("            }\n");
            }
            sb.append("            default -> throw new ").append(MALFORMED)
                    .append("(\"sealed subtype tag out of range for ")
                    .append(escapeJavaString(s.getTypeName().getCanonicalName()))
                    .append("\", null, null);\n")
                    .append("        };\n");
        } else if (kind instanceof Kind.OptionalT o) {
            String elemDef = ensureDeferredDecodeHelper(o.getElement(), false);
            String elemType = javaBoxedType(o.getElement());
            sb.append("        if (!_r.readBoolean()) {\n")
                    .append("            return java.util.Optional::empty;\n")
                    .append("        }\n")
                    .append("        final ").append(FN0).append('<').append(elemType).append("> _elem = ")
                    .append(elemDef).append("(_r);\n")
                    .append("        return () -> java.util.Optional.of(_elem.invoke());\n");
        } else if (kind instanceof Kind.ListT l) {
            String elemDef = ensureDeferredDecodeHelper(l.getElement(), false);
            String elemType = javaBoxedType(l.getElement());
            sb.append("        int _count = _r.collectionCount();\n")
                    .append("        final java.util.ArrayList<").append(FN0).append('<').append(elemType)
                    .append(">> _items = new java.util.ArrayList<>(_count);\n")
                    .append("        for (int _i = 0; _i < _count; _i++) {\n")
                    .append("            _items.add(").append(elemDef).append("(_r));\n")
                    .append("        }\n")
                    .append("        return () -> {\n")
                    .append("            java.util.ArrayList<").append(elemType).append("> _out = new java.util.ArrayList<>(_items.size());\n")
                    .append("            for (").append(FN0).append('<').append(elemType).append("> _item : _items) {\n")
                    .append("                _out.add(_item.invoke());\n")
                    .append("            }\n")
                    .append("            return java.util.Collections.unmodifiableList(_out);\n")
                    .append("        };\n");
        } else if (kind instanceof Kind.SetT s) {
            String elemDef = ensureDeferredDecodeHelper(s.getElement(), false);
            String elemType = javaBoxedType(s.getElement());
            sb.append("        int _count = _r.collectionCount();\n")
                    .append("        final java.util.ArrayList<").append(FN0).append('<').append(elemType)
                    .append(">> _items = new java.util.ArrayList<>(_count);\n")
                    .append("        for (int _i = 0; _i < _count; _i++) {\n")
                    .append("            _items.add(").append(elemDef).append("(_r));\n")
                    .append("        }\n")
                    .append("        return () -> ").append(CODEC).append(".INSTANCE.buildUniqueSet(_items, null);\n");
        } else if (kind instanceof Kind.MapT m) {
            String keyType = javaBoxedType(m.getKey());
            String valType = javaBoxedType(m.getValue());
            String keyHelper = ensureDecodeHelper(m.getKey(), false);
            String valDef = ensureDeferredDecodeHelper(m.getValue(), false);
            sb.append("        final java.util.Map<").append(keyType).append(", ").append(FN0).append('<').append(valType)
                    .append(">> _entries = _r.map(() -> ").append(keyHelper).append("(_r), () -> ")
                    .append(valDef).append("(_r));\n")
                    .append("        return () -> {\n")
                    .append("            java.util.LinkedHashMap<").append(keyType).append(", ").append(valType)
                    .append("> _out = new java.util.LinkedHashMap<>(_entries.size());\n")
                    .append("            for (java.util.Map.Entry<").append(keyType).append(", ").append(FN0).append('<').append(valType)
                    .append(">> _entry : _entries.entrySet()) {\n")
                    .append("                _out.put(_entry.getKey(), _entry.getValue().invoke());\n")
                    .append("            }\n")
                    .append("            return java.util.Collections.unmodifiableMap(_out);\n")
                    .append("        };\n");
        } else {
            throw new IllegalArgumentException("Unsupported deferred Path A decode kind: " + kind);
        }
    }

    private static String readComponentExpr(String receiver, Kind.Component comp) {
        Kind.Reader reader = comp.getReader();
        if (reader instanceof Kind.Reader.Method m) {
            return receiver + "." + m.getName() + "()";
        }
        if (reader instanceof Kind.Reader.Field f) {
            return receiver + "." + f.getName();
        }
        if (reader instanceof Kind.Reader.KotlinProperty p) {
            return receiver + "." + BoundaryTypes.INSTANCE.kotlinGetterName(p.getName()) + "()";
        }
        throw new IllegalArgumentException("Unsupported component reader: " + reader);
    }

    private static boolean isToStringKind(Kind kind) {
        return kind instanceof Kind.BigDecimalT
                || kind instanceof Kind.LocalDateT
                || kind instanceof Kind.LocalTimeT
                || kind instanceof Kind.LocalDateTimeT
                || kind instanceof Kind.OffsetDateTimeT
                || kind instanceof Kind.ZonedDateTimeT
                || kind instanceof Kind.DurationT
                || kind instanceof Kind.PeriodT
                || kind instanceof Kind.UriT;
    }

    private static String shapeKey(Kind kind) {
        if (kind instanceof Kind.EnumT e) {
            return "Enum:" + e.getTypeName().getBinaryName() + ":" + String.join(",", e.getWireNames());
        }
        if (kind instanceof Kind.EmptyObjectT o) {
            return "Obj:" + o.getTypeName().getBinaryName();
        }
        if (kind instanceof Kind.RecordT r) {
            StringBuilder sb = new StringBuilder("Rec:").append(r.getTypeName().getBinaryName()).append('(');
            for (Kind.Component c : r.getComponents()) {
                sb.append(c.getName()).append(':').append(shapeKey(c.getKind())).append(';');
            }
            return sb.append(')').toString();
        }
        if (kind instanceof Kind.SealedT s) {
            StringBuilder sb = new StringBuilder("Sealed:").append(s.getTypeName().getBinaryName()).append('(');
            for (Kind.Subtype sub : s.getSubtypes()) {
                sb.append(sub.getTag()).append('=').append(shapeKey(sub.getKind())).append(';');
            }
            return sb.append(')').toString();
        }
        if (kind instanceof Kind.NullableT n) return "Nullable(" + shapeKey(n.getElement()) + ")";
        if (kind instanceof Kind.OptionalT o) return "Optional(" + shapeKey(o.getElement()) + ")";
        if (kind instanceof Kind.ListT l) return "List(" + shapeKey(l.getElement()) + ")";
        if (kind instanceof Kind.SetT s) return "Set(" + shapeKey(s.getElement()) + ")";
        if (kind instanceof Kind.MapT m) return "Map(" + shapeKey(m.getKey()) + "," + shapeKey(m.getValue()) + ")";
        if (kind instanceof Kind.InputSnapshot snap) return "Snap(" + snap.getMaximumBytes() + ")";
        return kind.getClass().getSimpleName();
    }
}
