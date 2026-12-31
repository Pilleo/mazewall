package demo.vulnapp.config

import demo.vulnapp.service.AdminService
import demo.vulnapp.service.DefaultAdminService
import demo.vulnapp.service.DefaultDeserializationService
import demo.vulnapp.service.DefaultFileService
import demo.vulnapp.service.DefaultProxyService
import demo.vulnapp.service.DefaultXmlImportService
import demo.vulnapp.service.DefaultYamlImportService
import demo.vulnapp.service.DeserializationService
import demo.vulnapp.service.FileService
import demo.vulnapp.service.ProxyService
import demo.vulnapp.service.XmlImportService
import demo.vulnapp.service.YamlImportService
import dev.mazewall.enforcer.api.FileSystemPolicy
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.restrictFurtherWith
import dev.mazewall.sbob.runtime.SbobParser
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.web.multipart.MultipartFile
import java.nio.file.Files
import java.nio.file.Paths
import java.util.logging.Logger

@Configuration
@ConditionalOnProperty(name = [MazewallProtectionBootstrap.RESOLVED_PROPERTY], havingValue = "true")
internal class MazewallConfig(
    private val executorOwner: ServiceExecutorOwner,
    private val resources: ServiceResourceBindings,
) {
    private val logger = Logger.getLogger(MazewallConfig::class.java.name)

    private fun prepareOperation(basePolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>): OwnedServiceOperation {
        val sbobPath = System.getProperty("mazewall.sbob.path") ?: "/app/sbob.yaml"
        val bobFile = Paths.get(sbobPath)
        check(Files.isRegularFile(bobFile)) {
            "Required profile evidence is missing at $sbobPath. Complete profiling and orderly shutdown before enforcement."
        }
        val evidenceFile = ProfileArtifactPublisher.resolveEvidencePath(bobFile)
        logger.info("Engaging SBoB ENFORCEMENT mode. Loading ruleset from: $sbobPath")
        val finalPolicy = SbobParser.parseToPolicy(evidenceFile, basePolicy).restrictFurtherWith(basePolicy)

        return executorOwner.prepare(finalPolicy)
    }

    @Bean
    fun adminService(): AdminService {
        val realService = DefaultAdminService()
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).filesystem(FileSystemPolicy.DenyAll)
            .allowJvmClasspath()
            .allowMmapExec()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : AdminService {
            override fun logMessage(apiVersion: String) = executor.call { realService.logMessage(apiVersion) }
        }
    }

    @Bean
    fun proxyService(): ProxyService {
        val realService = DefaultProxyService()
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).filesystem(FileSystemPolicy.DenyAll)
            .allowJvmClasspath()
            .allowMmapExec()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : ProxyService {
            override fun fetchUrl(url: String) = executor.call { realService.fetchUrl(url) }
        }
    }

    @Bean
    fun xmlImportService(): XmlImportService {
        val realService = DefaultXmlImportService()
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).allowMmapExec()
            .allowFsRead(resources.data.toString())
            .allowJvmClasspath()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : XmlImportService {
            override fun importXStream(xmlContent: String) = executor.call { realService.importXStream(xmlContent) }

            override fun importXXE(xmlContent: String) = executor.call { realService.importXXE(xmlContent) }
        }
    }

    @Bean
    fun yamlImportService(): YamlImportService {
        val realService = DefaultYamlImportService()
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).allowMmapExec()
            .allowFsRead(resources.data.toString())
            .allowJvmClasspath()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : YamlImportService {
            override fun importYaml(yamlContent: String) = executor.call { realService.importYaml(yamlContent) }
        }
    }

    @Bean
    fun fileService(): FileService {
        val realService = DefaultFileService(resources.uploads.toFile())
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).allowMmapExec()
            .allowFsRead(resources.uploads.toString())
            .allowFsWrite(resources.uploads.toString())
            .allowJvmClasspath()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : FileService {
            override fun extractZip(file: MultipartFile) = executor.call { realService.extractZip(file) }

            override fun runCommand(cmd: String) = executor.call { realService.runCommand(cmd) }
        }
    }

    @Bean
    fun deserializationService(): DeserializationService {
        val realService = DefaultDeserializationService()
        val basePolicy = WorkerPolicyBuilder
            .denyList()
            .base(
                WorkerPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .allowJvmClasspath()
                    .build() as Policy<PolicyScope.ThreadLocalOnly, *>,
            ).allowMmapExec()
            .allowFsRead(resources.data.toString())
            .allowJvmClasspath()
            .build()
        val executor = prepareOperation(basePolicy)
        return object : DeserializationService {
            override fun importJackson(jsonContent: String) = executor.call { realService.importJackson(jsonContent) }

            override fun importJava(bytes: ByteArray) = executor.call { realService.importJava(bytes) }
        }
    }
}
