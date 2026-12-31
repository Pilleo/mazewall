package dev.mazewall.spring.starter;

import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** Auto-configures fail-closed {@code @MazewallOperation} validation across all Spring beans. */
@AutoConfiguration
public class MazewallStarterAutoConfiguration {
    @Bean
    @ConditionalOnMissingBean(MazewallOperationBeanPostProcessor.class)
    public static MazewallOperationBeanPostProcessor mazewallOperationBeanPostProcessor(
            ObjectProvider<MazewallOperationRegistration> registrations) {
        List<MazewallOperationRegistration> configured = registrations.orderedStream().toList();
        return new MazewallOperationBeanPostProcessor(configured);
    }
}
