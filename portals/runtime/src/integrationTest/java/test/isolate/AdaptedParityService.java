package test.isolate;

import java.util.List;

public interface AdaptedParityService {
    TokenValue transform(TokenValue input);

    List<TokenValue> transformAll(List<TokenValue> values);
}
