package dummy.violator

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import java.lang.foreign.MemorySegment

public class DummyViolatingClass {
    public lateinit var segment: MemorySegment
}
