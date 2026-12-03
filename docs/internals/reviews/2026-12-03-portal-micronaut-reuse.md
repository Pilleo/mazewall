# Portal receiver reuse review

The inspection pins Micronaut Serialization **2.15.1** and Micronaut Core
**4.9.8**, the Core version in that Serde tag's build catalog. The current
Portal codec is the comparison baseline. This is a source review of the
[Portal receiver contract](../designs/portal-design.md#receiver-side-trust-contract).
[Serde build catalog](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/gradle/libs.versions.toml)

| Path | Decision | Evidence |
|---|---|---|
| Generated `BeanIntrospection` metadata | Reuse as a build-time input in a future Micronaut frontend. Generate the missing receiver-owned projection and binding to supported reconstruction operations. | The processor selects primary and default constructors and can select a builder. The introspection exposes constructor arguments and read/write properties. It can instantiate the bean and dispatch property access, so metadata alone establishes neither the effect nor the equivalence of those operations. [Processor](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/core-processor/src/main/java/io/micronaut/inject/beans/visitor/IntrospectedTypeElementVisitor.java#L441-L459) · [Introspection API](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/core/src/main/java/io/micronaut/core/beans/BeanIntrospection.java#L88-L141) |
| General Serde decoding in the host | Reject as the direct Portal receiver. | The registry resolves injectable deserializers by argument and falls back to object or array decoding. Nested properties can select annotation-provided deserializers via the decoder context and invoke their `createSpecific` methods. The object path can dispatch among locally discovered subtypes using a discriminator, use a configured default, or decode untyped objects dynamically. [Registry](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/DefaultSerdeRegistry.java#L443-L500) · [Nested resolution](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/deserializers/DeserBean.java#L637-L653) · [Object decoder](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/deserializers/ObjectDeserializer.java#L75-L122) |
| Configured Serde in the worker | Reuse for the selected worker workload, subject to future corpus and equivalence testing. | Application Serde configuration can retain its custom deserializers, mix-ins and centrally imported DTOs inside the confined process. Those choices do not establish the host projection. [Custom Serde](https://micronaut-projects.github.io/micronaut-serialization/2.15.1/guide/#serdes) · [Central imports](https://micronaut-projects.github.io/micronaut-serialization/2.15.1/guide/#serdeImport) |

## What remains unqualified in the host

- **Construction and setters.** The simple Serde path can invoke a
  pre-instantiation callback and the no-arg constructor before reading
  properties. The specific path can instantiate with decoded arguments and
  invoke setters or any-setter handling before returning. Validating the final
  object leaves those effects in place. Builders, factories, initialization,
  setters and any-setters need their own qualification. The passive-record
  work owns the current codec's mechanical subset.
  [Simple path](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/deserializers/SimpleObjectDeserializer.java#L58-L103)
  · [Specific path](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/deserializers/SpecificObjectDeserializer.java#L919-L942)

- **Runtime selection and fallback.** The default Core introspector loads
  generated references from classpath services. Serde can redirect a type
  using `Deserializable.as`, annotation metadata, or a default implementation.
  Its decoder context can override deserialization configuration. Pinning the
  root type alone leaves nested codec selection, coercion/default rules,
  subtype dispatch, custom key conversion and application callbacks to that
  machinery.
  [Core reference lookup](https://github.com/micronaut-projects/micronaut-core/blob/v4.9.8/core/src/main/java/io/micronaut/core/beans/DefaultBeanIntrospector.java#L85-L133)
  · [Serde type redirects](https://github.com/micronaut-projects/micronaut-serialization/blob/v2.15.1/serde-support/src/main/java/io/micronaut/serde/support/DefaultSerdeIntrospections.java#L145-L212)
  · [Key converters](https://micronaut-projects.github.io/micronaut-serialization/2.15.1/guide/#keys)

The reviewed public entry points provide no single guard over transitive
callbacks and fallback. Reuse the metadata without per-DTO edits where an
existing or centrally generated introspection describes the effective parser
model. Qualify any selected creator against the receiver contract before
emitting a binding, and reject unresolved shapes or configuration. This
approach requires neither a fork nor a framework dependency in Portal core.
Its next evidence is a pinned corpus and separate honest-equivalence and
hostile-reconstruction tests.
