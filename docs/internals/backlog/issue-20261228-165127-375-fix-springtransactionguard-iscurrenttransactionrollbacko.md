---
title: "Fix SpringTransactionGuard.isCurrentTransactionRollbackOnly swallowing java.lang.Error"
severity: "HIGH"
status: "open"
dependencies: []
component: "integrations-spring"
target_files:
  - "integrations/spring/mazewall-spring-boot/src/main/java/dev/mazewall/spring/SpringTransactionGuard.java"
target_symbols:
  - "isCurrentTransactionRollbackOnly"
open_questions: false
---

# [HIGH] Fix SpringTransactionGuard.isCurrentTransactionRollbackOnly swallowing java.lang.Error

**Context:** Wave 5 concurrency audit (#420 item 4, #423 item 20) found that SpringTransactionGuard.isCurrentTransactionRollbackOnly() (SpringTransactionGuard.java:177-184) catches Throwable and returns false, swallowing fatal java.lang.Error (OutOfMemoryError, StackOverflowError, VirtualMachineError) and falsely reporting the transaction as not rollback-only.

**Needed:** Verify with ./gradlew -PincludeSpringIntegration=true :integrations:spring:mazewall-spring-boot:test --tests dev.mazewall.spring.JdbcTransactionTest.

---
<!-- id: issue-20261228-165127-375-fix-springtransactionguard-iscurrenttransactionrollbacko  file: issue-20261228-165127-375-fix-springtransactionguard-iscurrenttransactionrollbacko.md -->
