package unit.portal.budget

@JvmRecord
public data class ProfiledDto(
    public val value: String,
)

public interface ProfiledReplyContract {
    public fun bytesReply(input: ByteArray): ByteArray

    public fun intReply(): Int

    public fun stringReply(): String

    public fun listReply(): List<Int>

    public fun dtoReply(): ProfiledDto
}
