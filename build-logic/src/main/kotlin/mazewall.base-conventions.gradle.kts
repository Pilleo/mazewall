import io.mazewall.build.BuildPolicy

group = BuildPolicy.GROUP
version = BuildPolicy.VERSION

dependencyLocking {
    lockAllConfigurations()
    if (rootProject.layout.projectDirectory
            .file("gradle.lockfile")
            .asFile.isFile
    ) {
        lockMode.set(LockMode.STRICT)
    }
}
