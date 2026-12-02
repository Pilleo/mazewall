package io.mazewall.portal

/** Generated selector for one application-configured isolation group. */
public class PortalGroup<G : Any>(
    internal val id: String,
) {
    init {
        require(id.isNotBlank()) { "portal isolation group must not be blank" }
    }
}

/** Generated service binding carrying its exact contract, service ID and isolation group. */
public class PortalServiceRef<G : Any, S : Any>(
    internal val groupId: String,
    serviceId: String,
    internal val contract: Class<S>,
) {
    internal val id: PortalServiceId = PortalServiceId(serviceId)

    init {
        require(groupId.isNotBlank()) { "portal isolation group must not be blank" }
    }
}
