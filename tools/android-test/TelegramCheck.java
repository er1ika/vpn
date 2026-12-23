package io.github.er1ika.localvpn.engine;

import java.io.DataInputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Ведёт себя как приложение Telegram, которое ничего не знает о VPN: идёт прямо в датацентр. */
public final class TelegramCheck {
    public static void main(String[] args) {
        for (String ip : args) {
            long started = System.currentTimeMillis();
            String result;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(ip, 443), 10_000);
                s.setSoTimeout(30_000);
                byte[] hello = Telegram.hello();
                s.getOutputStream().write(hello);
                byte[] reply = new byte[Telegram.REPLY];
                new DataInputStream(s.getInputStream()).readFully(reply);
                result = Telegram.isReply(hello, reply) ? "OK" : "FAIL чужой ответ";
            } catch (Exception e) {
                result = "FAIL " + e;
            }
            System.out.println(ip + " " + result + ", мс: " + (System.currentTimeMillis() - started));
        }
    }
}
