import io.mazewall.build.BuildPolicy

group = BuildPolicy.GROUP
version = BuildPolicy.VERSION

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}
