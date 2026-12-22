package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.nio.channels.SocketChannel;

/** Меняет IP TTL исходящего сокета. В стандартной Java такой возможности для TCP нет. */
public interface TtlControl {
    void setTtl(SocketChannel channel, int ttl) throws IOException;
}
