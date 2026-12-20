package io.mazewall.platform.seccomp.daemon

import io.mazewall.platform.daemon.UnixListenDaemonState
import io.mazewall.platform.lifecycle.MazewallInternal

/** Shared listen-loop state; name retained for existing seccomp callers. */
@MazewallInternal
public typealias SeccompDaemonState = UnixListenDaemonState
