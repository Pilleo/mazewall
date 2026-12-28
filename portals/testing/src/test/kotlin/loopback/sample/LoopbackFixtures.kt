package loopback.sample

interface LoopbackEchoContract {
    fun greet(name: String): String
}

class LoopbackEchoImpl : LoopbackEchoContract {
    override fun greet(name: String): String = "hello, $name"
}
