package test.isolate;

import dev.mazewall.portal.PortalTypeAdapter;

public final class TokenTypeAdapter implements PortalTypeAdapter<TokenValue, TokenWire> {
    public TokenTypeAdapter() {}

    @Override
    public String getId() {
        return "integration-token-v1";
    }

    @Override
    public Class<TokenValue> getExternalType() {
        return TokenValue.class;
    }

    @Override
    public Class<TokenWire> getWireType() {
        return TokenWire.class;
    }

    @Override
    public TokenWire toWire(TokenValue value) {
        return new TokenWire(value.label(), value.sequence());
    }

    @Override
    public TokenValue fromWire(TokenWire wire) {
        return TokenValue.of(wire.label(), wire.sequence());
    }
}
