package test.patha

public interface SamplePathAWireContract {
    fun compute(
        count: Int,
        data: ByteArray,
        label: String,
    ): String
}
