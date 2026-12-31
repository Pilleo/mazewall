package dev.mazewall.testing.conformance

/**
 * Closed catalog of canonical conformance scenarios executed against the pure-JDK
 * `CanonicalCorridorWorkload` across enforcement flavours.
 */
public enum class ConformanceScenario(
    public val id: String,
    public val description: String,
) {
    S1_NIO_OPEN0("S1", "NIO FileChannel.open / Files.readString with and without NOFOLLOW_LINKS"),
    S2_NIO_OPENAT0("S2", "SecureDirectoryStream.newByteChannel openat path"),
    S3_LEGACY_IO("S3", "FileInputStream, FileOutputStream, and RandomAccessFile"),
    S4A_OVERLOAD_DISTINCT_LINES("S4a", "Same-name overloads on distinct source lines with debug info"),
    S4B_OVERLOAD_NO_DEBUG("S4b", "Same-name overloads compiled with -g:none (no line-number table)"),
    S5_NEGATIVE_BOUNDARIES("S5", "Unenrolled caller, outside-root read, symlink escape, and O_NOFOLLOW symlink"),
    S6_RAW_FFM_OPENAT("S6", "Raw JDK 25 FFM Linker downcall to openat/read/close"),
    S7_VIRTUAL_THREAD("S7", "File read executed from a Loom virtual thread"),
    S8_RETRANSFORM("S8", "Class retransformation via CanonicalRetransformAgent"),
    S9_MULTI_PRIMITIVE("S9", "mkdir, create+unlink, chmod, loopback TCP bind/connect, and /bin/true exec"),
    S10_ENOENT_AND_CONTENTION("S10", "Missing-file ENOENT semantics and 4-platform/2-virtual contention"),
    S11_FULL_BOB_PARITY("S11", "Full Java-surface BillOfBehavior parity: NIO R/W, FIS/FOS/RAF r+rw, FS mutations, TCP/UDP/AF_UNIX connect+bind, ProcessBuilder argv"),
}

public object CanonicalScenarioCatalog {
    public const val REQUIRED_FLAVOURS_PROPERTY: String = "mazewall.conformance.requiredFlavours"

    public const val WORKLOAD_MAIN_CLASS: String =
        "com.example.mazewall.conformance.CanonicalCorridorWorkload"
    public const val ENROLLED_OPERATION_CLASS: String =
        "com.example.mazewall.conformance.CanonicalCorridorWorkload\$EnrolledOperation"
    public const val UNENROLLED_HELPER_CLASS: String =
        "com.example.mazewall.conformance.CanonicalCorridorWorkload\$UnenrolledHelper"
    public const val OVERLOAD_STRIPPED_CLASS: String =
        "com.example.mazewall.conformance.OverloadStrippedWorkload"
    public const val RETRANSFORM_TARGET_CLASS: String =
        "com.example.mazewall.conformance.CanonicalCorridorWorkload\$RetransformTarget"
    public const val RETRANSFORM_AGENT_CLASS: String =
        "com.example.mazewall.conformance.CanonicalRetransformAgent"

    public const val MODE_CORE: String = "core"
    public const val MODE_OVERLOAD_DISTINCT: String = "overload-distinct"
    public const val MODE_OVERLOAD_NODEBUG: String = "overload-nodebug"
    public const val MODE_LEGACY_IO: String = "legacy-io"
    public const val MODE_NEGATIVE: String = "negative"
    public const val MODE_RAW_FFM: String = "raw-ffm"
    public const val MODE_VTHREAD: String = "vthread"
    public const val MODE_RETRANSFORM: String = "retransform"
    public const val MODE_MULTI_PRIMITIVE: String = "multi-primitive"
    public const val MODE_CONTENTION: String = "contention"
    public const val MODE_ENOENT: String = "enoent"
    public const val MODE_HIGH_THREAD_SCALE: String = "high-thread-scale"
    public const val MODE_FULL_BOB_PARITY: String = "full-bob-parity"

    public const val CORE_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#runCore(Ljava/nio/file/Path;Ljava/nio/file/Path;)V"
    public const val READ_ALLOWED_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readAllowed(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val READ_ALLOWED_NO_FOLLOW_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readAllowedNoFollow(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val READ_VIA_OPENAT_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readViaOpenat(Ljava/nio/file/Path;Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val READ_VIA_FIS_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readViaFis(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val WRITE_VIA_FOS_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#writeViaFos(Ljava/nio/file/Path;)V"
    public const val WRITE_VIA_FOS_PAYLOAD_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#writeViaFos(Ljava/nio/file/Path;Ljava/lang/String;)V"
    public const val READ_VIA_RAF_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readViaRaf(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val OPEN_SHARED_1_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#openShared(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val OPEN_SHARED_2_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#openShared(Ljava/nio/file/Path;I)Ljava/lang/String;"
    public const val RUN_STRIPPED_ENTRY_SPEC: String =
        "$OVERLOAD_STRIPPED_CLASS#runStripped(Ljava/nio/file/Path;)V"
    public const val OPEN_STRIPPED_1_ENTRY_SPEC: String =
        "$OVERLOAD_STRIPPED_CLASS#openStripped(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val OPEN_STRIPPED_2_ENTRY_SPEC: String =
        "$OVERLOAD_STRIPPED_CLASS#openStripped(Ljava/nio/file/Path;I)Ljava/lang/String;"
    public const val UNENROLLED_OPEN_ENTRY_SPEC: String =
        "$UNENROLLED_HELPER_CLASS#openUnenrolled(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val RAW_FFM_OPENAT_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readViaRawFfmOpenat(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val VTHREAD_READ_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readOnVirtualThread(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val RETRANSFORM_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#runRetransform(Ljava/nio/file/Path;Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val RETRANSFORM_TARGET_READ_ENTRY_SPEC: String =
        "$RETRANSFORM_TARGET_CLASS#read(Ljava/nio/file/Path;)Ljava/lang/String;"
    public const val MULTI_PRIMITIVE_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#runMultiPrimitive(Ljava/nio/file/Path;)V"
    public const val ENOENT_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#readMissingEnoent(Ljava/nio/file/Path;)V"
    public const val CONTENTION_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#runContention(Ljava/nio/file/Path;Ljava/nio/file/Path;)V"
    public const val FULL_BOB_PARITY_ENTRY_SPEC: String =
        "$WORKLOAD_MAIN_CLASS#runFullBobParity(Ljava/nio/file/Path;)V"
}
